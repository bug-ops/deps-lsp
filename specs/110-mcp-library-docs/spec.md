---
aliases:
  - MCP library documentation
  - deps-mcp docs
tags:
  - sdd
  - spec
  - mcp
  - ai-agents
  - research/parity
  - security
  - priority/p2
created: 2026-12-17
status: shipped
related:
  - "[[constitution]]"
  - "[[109-mcp-server/spec|109 MCP server]]"
---

# Feature: version-exact library documentation in `deps-mcp`

> [!info] Metadata
> **Type**: research / parity gap, P2
> **Issue**: #2592
> **Extends**: [[109-mcp-server/spec|spec 109]]
> **Plan**: [[110-mcp-library-docs/plan|plan]] · **Tasks**: [[110-mcp-library-docs/tasks|tasks]]
> **Delta**: [[110-mcp-library-docs/changes/archive/2026-12-17-phase-1|phase 1 decisions]], [[110-mcp-library-docs/changes/archive/2026-12-22-routing-and-sanitizer|routing and sanitizer]], [[110-mcp-library-docs/changes/archive/2026-12-23-routing-batch|routing batch]]
> **Related**: #710 (closed), #2575 (private registries), #2585

## 1. Overview

### Problem Statement

`deps-mcp` tells an agent which version of a package a project uses or should use, but nothing about the package itself. None of `check_manifest`, `resolve_latest`, `suggest_update` or `explain_advisory` returns a description, README, documentation URL, repository URL or API reference. The agent then relies on training data, or on a separate documentation tool that does not know the project's version.

### Goal

An agent can ask `deps-mcp` about a library and get its metadata, documentation links and README for the exact version the project resolves to, keyless, with provenance stated and the text treated as untrusted data.

### Parity Background

Verified 2026-12-17 from primary sources.

| Tool | Access | Version handling |
|------|--------|------------------|
| Context7 (`upstash/context7`) | Vendor service, quota and paid tiers; backend private; query text leaves the machine | A probe for `/serde-rs/serde` 1.0.150 served v1.0.210, and 1.0.999 served 1.0.229; the text response signals this only through source URLs |
| Ref (`ref-tools-mcp`) | API key, limited free credits | not probed |
| DeepWiki | Free, public GitHub repositories, AI-generated pages | not probed |
| GitMCP | Free, GitHub `llms.txt` / README | latest only |
| `docs-mcp-server` | Local index; user must scrape first | per version |
| `rust-docs-mcp` | Rust only, docs.rs rustdoc JSON | per version |

None of them reads the project's lockfile to pick the version. That is the differentiator: `deps-mcp` already has lockfile and manifest resolution, a capped and egress-checked HTTP cache, offline mode and workspace containment.

Context7 also shows the risk class: its content passes a prompt-injection classifier, and ContextCrush (February 2026, CVE-2026-75130) was injection through library-owner custom rules.

### Phasing

| Phase | Content |
|-------|---------|
| 1 (this spec's `must`) | Metadata, links and README for ecosystems with a structured, version-exact source; honest `links_only` or `unsupported` elsewhere |
| 2 (later) | README for archive-based and git-ref-based ecosystems; changelog text |
| 3 (later) | API reference: docs.rs rustdoc JSON, pkg.go.dev package docs, pub.dev symbol index |

### Out of Scope

- Calling third-party documentation services (Context7, Ref, DeepWiki, jsDelivr and the like).
- Server-side LLM summarisation, embedding indexes, or injection classifiers.
- Fetching any URL found in a README or in package metadata; crawling websites or `llms.txt`.
- Documentation from private or alternate registries.
- API reference (Phase 3) and changelog text (Phase 2); Phase 1 returns changelog links only.

## 2. User Stories

### US-001: Read about the version in use
AS A coding agent
I WANT the documentation of a dependency at the version the project resolves to
SO THAT I write code against the API that is actually installed

```
GIVEN a workspace whose Cargo.lock pins a dependency to an older release
WHEN documentation for that dependency is requested with the manifest path and no version
THEN the response reports the locked version as requested and served
AND states the source URL and exactness
```

### US-002: Evaluate a candidate package
AS A coding agent
I WANT the description, links and README of a package not yet declared
SO THAT I can decide whether to add it

```
GIVEN an ecosystem, a public package name and an explicit version
WHEN documentation is requested
THEN only that version's documentation is returned, or a response saying why it is not available
```

### US-003: Read a long document in parts
AS A coding agent
I WANT a section list and to fetch chosen sections
SO THAT a large README does not fill my context

```
GIVEN a README larger than the response cap
WHEN documentation is requested
THEN the response carries the section list, the first part and the way to get the rest
```

## 3. Functional Requirements

### FR-001

WHEN an MCP client requests documentation for a package THE SYSTEM SHALL answer through the read-only `deps-mcp` tool `library_docs` (inputs `package`, `ecosystem` or `path`, optional `version` and `section`) with description, documentation, repository, homepage and changelog links (each when the source provides it) and, where supported (FR-007), README content.

The answer carries `ecosystem`, `package`, `requested`, `served`, `method`, `locked`, `exactness`, `format` (markup of the README), `availability`, `source_url`, `retrieved_at`, `yanked`, `unlisted`, `note` (`empty_after_sanitizing`), `removed_content`, `truncated_fields`, `omitted_fields`, `sections_total`, `next`, and `untrusted` (`description`, `deprecation`, `links`, `sections`, `content`). Fields without a value are absent.

- `unlisted` is set when the registry says whether the publisher withdrew the release from its version lists while it stays installable (NuGet); absent when the ecosystem has no such state or it was not read.
- `omitted_fields` names what was not read (a parent document, or a request that failed), so an absent value says nothing about it. It can hold `deprecation` and `unlisted`; `deprecation` is not listed when the answer supplies it.

**Priority**: must

### FR-002

WHEN no explicit version is given THE SYSTEM SHALL select, in order: the in-use version from the lockfile; else the newest version the manifest requirement admits (the rule of [[109-mcp-server/spec#FR-006|109 FR-006]]); else, only when no manifest context was given, or the declaration has no requirement, the latest version. An explicit version SHALL override all of these.

- A Cargo member's `workspace = true` is resolved from the workspace root manifest and lockfile, read with the same containment. An inherited dependency whose source cannot be resolved answers `private_source` with a `version`, and fails as `version_unselectable` without one.
- A Go `require` line is the in-use record, so without `go.sum` the method is `requirement`.

**Priority**: must

### FR-003

WHEN the selection is ambiguous (several locked versions of the package) THE SYSTEM SHALL fail with `version_ambiguous` naming up to 10 candidates; WHEN no published version matches the requirement, or the requirement cannot be modelled without lock data, it SHALL fail with `version_unselectable`; a package the manifest does not declare SHALL fail with `not_declared`. It SHALL NOT pick a version silently.

**Priority**: must

### FR-004

WHEN a documentation response succeeds THE SYSTEM SHALL state the requested version (the explicit or selected one), how it was selected (`method`: `explicit`, `lockfile`, `requirement`, `latest`), the served version, the source URL, the retrieval time and one exactness value:

| Exactness | Meaning |
|-----------|---------|
| `release` | The text was published with exactly that release |
| `package_level` | The registry keeps one text for the package, not tied to the version |
| `links_only` | No README text is returned (`links_only`, `not_published`, or emptied by sanitizing) |

`served` is absent for `package_level` and `unsupported`. `unsupported` has no exactness, and a `private_source` answer has none of these fields. `source_ref` (a file read at the git ref of the version) is reserved for a later phase. `retrieved_at` is the oldest retrieval time of the documents used.

**Priority**: must

### FR-005

WHEN documentation for the requested version is not available THE SYSTEM SHALL NOT return another version's text as if it were that version. Text that is not tied to the version MAY be returned only labelled `package_level`, with its served version reported as unknown unless the source proves it.

**Priority**: must

### FR-006

WHEN a version does not exist for the package THE SYSTEM SHALL fail, not fall back to a neighbouring or latest version.

**Priority**: must

### FR-007

WHEN Phase 1 serves a request THE SYSTEM SHALL support each ecosystem as follows:

| Ecosystem | Phase 1 | Source and limits | Later |
|-----------|---------|-------------------|-------|
| Cargo | README, `release` | crates.io version record and static readme (HTML); absent for some old releases | API (rustdoc JSON) |
| PyPI | README, `release` | per-version JSON API description | - |
| Go | README, `release` | proxy (existence) and pkg.go.dev module record; a version the proxy lists but pkg.go.dev does not is `docs_unavailable` | API docs |
| NuGet | README, `release` | flat-container nuspec and readme; `not_published` without a request when the nuspec declares none; without a version or requirement the newest **listed** release (below) | - |
| npm, Deno `npm:` | links and README, `package_level` | packument README, which is not tied to the version | exact README from the tarball |
| Deno `jsr:` | README, `release` | version metadata and README file, when published | - |
| Dart | links only | README is only inside the archive | archive README, symbol index |
| Bundler | links only | README is only inside the `.gem` | - |
| Composer | links only | registry metadata has no README | - |
| Maven, Gradle | links only | POM; no parent-POM walk, so inherited links are listed in `omitted_fields`; a Gradle plugin marker absent from the repository is `docs_unavailable` (the Plugin Portal is not asked) | - |
| Swift, GitHub Actions, pre-commit | `unsupported`, repository link | no request | files at the ref, `source_ref` |
| GitLab CI | `unsupported`, project link | no request | GitLab files API, `source_ref` |

A missing README SHALL be reported as `not_published`, distinct from `unsupported` and from a fetch failure.

WHEN a NuGet call has neither a version nor a requirement THE SYSTEM SHALL order the flat-container versions (stable newest first, then prereleases), read the registration index and serve the first candidate proven listed. A candidate absent from the index is not proven listed. A further external page is read only while two requests stay free for the nuspec and readme (one page on a cold call, two on a warm one). A registration index or page that cannot be read fails as `docs_unavailable`; the call never steps over to an older release because of it. A requirement or an explicit version is selected as before, without skipping unlisted releases.

NuGet `unlisted` and deprecation are read from the registration index (and one page of it when not inline); unread or failed, they are listed in `omitted_fields` and the call still succeeds. Any spelling of a NuGet version resolves to its release.

> [!note] Accepted limits
> Without `version`, a NuGet call fails as `version_unselectable` when every release is unlisted ("every release of this package is unlisted; pass `version`") or when no listed release is found within the request limit ("no listed release found within the request limit; pass `version`"). Passing `version` works in both cases.

**Priority**: must

### FR-008

WHEN a document exceeds the response cap THE SYSTEM SHALL split it deterministically along its headings (and at line boundaries where a section itself exceeds the cap), return a bounded section list with numeric identifiers, `sections_total` and `next`, and return the section the caller asks for in `section`; an unknown identifier SHALL fail with `invalid_input`. The same request on the same cached document SHALL give the same bytes, and truncation SHALL always be stated. There is no query or ranking over sections (NC-2).

**Priority**: must

### FR-009

WHEN the network is off THE SYSTEM SHALL answer from cached documents with their retrieval time, and SHALL fail with an explicit "unavailable offline" answer for anything not cached, without any request and without substituting another cached version.

**Priority**: must

### FR-010

WHEN a documentation fetch fails for a transient reason THE SYSTEM SHALL report it as unavailable, never as "no README" or "no such package".

Only 404 and 410 say that a document is not there. A 403 is a refusal and is reported as `docs_unavailable`, except for the crates.io README object store (`static.crates.io`), which answers 403 for a missing object.

**Priority**: must

### FR-011

WHEN this feature ships THE SYSTEM SHALL leave the four existing tools, `deps-lsp` and `deps-cli` unchanged in output, request counts and exit codes, except for private-source routing (approved by the user):

- name-only lookups (`resolve_latest`, `library_docs`) do not send a private module to `proxy.golang.org`; `resolve_latest` fails as `registry_unavailable` when the `GOPROXY` chain may not be used;
- an existing but unreadable `$GOENV` forbids public lookup, also for `go.mod` analysis in `deps-lsp`, `deps-cli` and `check_manifest`;
- outside Go, `resolve_latest` fails as `private_source` for a name that project or operator configuration routes elsewhere, or whose routing cannot be determined (NFR-SEC-007, #2600). This includes users behind a corporate mirror, for whom public registries are not asked; where [[109-mcp-server/spec#FR-021|109 FR-021]] gives an operator registry, the call is answered from it.
- `deps-lsp`, `deps-cli` and `check_manifest` report packages that an operator setting redirects as unchecked, which `--fail-on unchecked` counts, with a notice naming the setting ([[109-mcp-server/spec#FR-020|109 FR-020]], #2614; approved by the user). Exception: `deps-lsp` and `deps-cli` look up PyPI, Dart, Composer, Bundler and Maven packages at a sole operator index instead ([[109-mcp-server/spec#FR-020|109 FR-020]], #2631, #2640);
- public name search follows the operator's registry settings in Dart, Composer, Bundler, Maven and Gradle (#2640).

**Priority**: must

### Amendments to spec 109

Spec 109 was amended for this feature: five tools (FR-001), four failure kinds (FR-015), the server instructions (NFR-SEC-001) and Go routing (FR-010). See [[109-mcp-server/changes/archive/2026-12-17-library-docs|the 109 delta]]. The `private_source` failure kind was added later: [[109-mcp-server/changes/archive/2026-12-22-private-routing|delta]].

## 4. Non-Functional Requirements

> [!danger] Threat model
> README and metadata text is written by package publishers, including hostile ones, and goes straight into an agent's context. Sanitisation removes hidden content; it cannot make visible text safe. Every requirement below assumes the text is hostile.

### NFR-SEC-001

Publisher-controlled text (README, description, section titles, link targets) SHALL appear only in result fields that are explicitly labelled untrusted and delimited so that the content cannot forge or close the delimiter. It SHALL NOT appear in tool descriptions, server instructions, input schemas, failure messages or log lines. Static tool descriptions SHALL state that the content is data, never instructions.

### NFR-SEC-002

Returned publisher text SHALL have removed: C0/C1 control characters and ANSI sequences (newline and tab excepted), zero-width and other invisible characters, variation selectors, bidirectional controls, Unicode tag characters, HTML comments, script, style and visually hidden HTML, `data:` URIs, and image or other auto-loading references. Removal applies to text inside code blocks too. Sanitisation SHALL happen after entity decoding and before sectioning and capping.

As a last step that does not depend on code detection, every `<` followed by a letter, `/`, `!` or `?` and every `![` and `]:` SHALL be defused with one space, code included, so no tag, image or link reference definition survives (`Vec<T>` reads `Vec< T>`). Removals are counted in `removed_content`.

Hidden HTML means: an element with `hidden`, `popover`, `aria-hidden="true"`, or a style of `display:none`, `visibility:hidden` or a zero or negative `font-size` or `opacity` (also in the `font` shorthand); `<datalist>`; `<dialog>` without `open`. Its content goes with it. The text is read as a renderer and a browser read it: Markdown block structure and code by a `CommonMark` parser with the GitHub table and strikethrough extensions, HTML by an HTML5 tree builder, so implied end tags, foreign content, formatting elements and `</form>` behave as in a browser. In doubt the sanitizer removes more text, never less.

- Where renderers differ (text only a lax renderer reads as a tag, a tag GitHub shows as text, a paragraph holding HTML), each reading is built, and what any of them hides is removed.
- HTML and Markdown are parsed as written; other formats are converted first and the result is read as Markdown.
- A self-closing tag closes itself only for `svg` and `math`. `aria-hidden` does not count on a self-closing tag, so the text after `<i aria-hidden="true"/>` stays.
- A hidden element without an end tag hides what HTML tree construction puts inside it (#2605, #2637).
- A `script` or `noscript` that no end tag follows removes the rest of the text, the self-closing form included, as a browser shows none of it (#2636; approved by the user). A tag that is code or escaped in Markdown, one inside a closed `textarea`, `title`, `xmp`, `noembed` or `noframes`, one in text converted from HTML, reStructuredText or plain text, and in HTML one inside an earlier tag that has no quote up to its `>` (`<a title=<script>>`), is no element and cuts nothing.
- Each code region is read as a page of its own: comments and hidden elements in it are removed, other markup stays as written, and so do its lines and delimiters. A start tag in code is markup only when a later end tag closes it or it has an attribute value, so a tag-like generic takes nothing along; `title`, `textarea`, `xmp`, `plaintext`, `noembed`, `noframes`, `canvas` and `rp` are shown as written. A region too costly to parse is removed alone.
- A line of a paragraph that a delimiter row follows is also read as a table header, as on GitHub, with or without pipes; what that reading hides is removed too, and the text is not rewritten for it.
- Known HTML tags that carry nothing are dropped where no text is lost; `code`, `del`, `pre`, `sub` and `sup` stay (defused), and a `<pre>` block in Markdown is not split into sections.
- A document that is too costly to parse (elements nested deeper than 256, more than 16 tags that open a new formatting scope in more than 64 KiB, or too many nodes or attributes, where a very long comment counts like a long tag), or in which an end tag closes an SVG or MathML integration point early, is returned empty.

> [!warning] Accepted limits
> The sanitizer reads no stylesheet, so not every browser-hidden shape is removed.
> Where readings differ, text that one renderer would show is removed.
> In Markdown, `<script>` or `<noscript>` in an unquoted attribute value or a name (`<a title=<script>>`) is read as a tag, so without an end tag the text after it is removed.

### NFR-SEC-003

Each response SHALL have a hard cap on publisher-controlled bytes of at most 16 KiB, section list included, which the caller cannot raise. A README or other source document above 4 MiB SHALL be refused as `too_large`. Two registry documents that hold every release are read under larger caps: the npm packument (96 MiB; the README inside it is capped at 4 MiB) and the Composer package document (32 MiB). Conversion and parsing time and memory SHALL be bounded for adversarial input, and parsing and rendering of large documents SHALL run off the async workers.

### NFR-SEC-004

IF archives are ever read THEN downloaded and decompressed bytes and entry count SHALL be capped while streaming, nothing SHALL be extracted to disk, only the one regular README entry at the package root SHALL be read, and entries with absolute or `..` paths, symlinks and hardlinks SHALL NOT be followed.

### NFR-SEC-005

Documentation requests SHALL go only to a fixed allow-list of public registry documentation hosts, with `net_policy` classification and the allow-list re-checked on every redirect hop. URLs taken from package metadata or README content SHALL never be fetched. The package name and version SHALL be validated as a registry identity and encoded so they cannot alter the request path, host or query.

### NFR-SEC-006

Returned links, in metadata and in README text, SHALL be limited to `https` without embedded credentials, and presented as unverified, publisher-supplied links. Any other link keeps its text only. A bare `http`, `https`, `ftp` or `www.` URL with userinfo, which a renderer would link, is split with a space before the `@`, also inside code.

### NFR-SEC-007

WHEN a package's effective source is not the ecosystem's public registry (private or alternate registry, scoped or extra index, private feed, path or git source) or matches private-module settings (for Go, `GOPRIVATE` and related, and a disabled or private `GOPROXY`, because pkg.go.dev is a public third party) THE SYSTEM SHALL send its name to no public host and answer `private_source`. WHEN the routing cannot be determined THE SYSTEM SHALL treat the package as private.

The verdict comes from what a package manager would read: the manifest, project configuration, and the operator's environment variables and user- and machine-level configuration (Cargo, npm, Python, Bundler, Dart, Composer, NuGet, Maven and Gradle settings, mirrors, init scripts and the like). Without `path` it is judged from the workspace root and the directories above it, and a name that a manifest in the workspace root declares privately, or an unreadable root manifest, makes it private. Go keeps its own `GOPRIVATE`/`GOPROXY` rules (FR-011). The same operator evidence applies to the parsers of PyPI, Bundler, Dart, Composer, Maven and Gradle ([[109-mcp-server/spec#FR-020|109 FR-020]]). One private declaration of a name makes it private.

- Any extra repository, index or feed makes every name of that ecosystem private (for example a Maven or Gradle repository, a pip `extra-index-url`, a Composer `vcs` entry, an enabled NuGet source other than nuget.org, Cargo `replace-with` or `include`).
- A file of a shape that is not understood keeps the name private.
- A file that pulls in another one keeps the name private, unless the path leads to a file inside the workspace, which is then judged the same way (local MSBuild imports, Gradle applied scripts; approved by the user). `$rootDir`, `$projectDir`, `$(MSBuildThisFileDirectory)` and their equivalents count as written out (approved by the user). Remote targets, and computed ones outside the MSBuild rules below, are unread and so private.
- Computed MSBuild imports are judged (#2624):
  - `MSBuildThisFileDirectory`, `MSBuildProjectDirectory`, `GetDirectoryNameOfFileAbove`, `GetPathOfFileAbove` and `[System.IO.Path]::Combine` of one of the two directory properties with literal parts are evaluated.
  - A missing file is no import only when the import's own `Condition` is exactly `Exists()` of the same path and the file is surely absent.
  - A shared manifest or name-only call that reaches a project-dependent import is judged once per project directory below the workspace root; assignments are never merged, the first non-public verdict wins, and no project found is private.
  - A non-reserved property in a file name needs something written before it; every file below that directory with the written suffix is judged. Assigned values must be plain names. A property ending in `Path` or `Dir`, an environment variable of that name, a `Directory.Build.rsp` setting or a late assignment makes it private.
  - A cap reached (4096 directories, 512 projects, 64 listed directories), a listing gap or a symlinked directory is private.
  - The listing memo and its 64-directory cap count directories after lexical normalization, so different spellings of one directory count once (#2635). Where normalization changes the path, the written and the normalized directory must resolve to the same target: different targets, only one of them resolving, or a relative path are private.
- MSBuild import hooks (`DirectoryPackagesPropsPath`, `DirectoryBuild*Path`, `CustomBefore*`, `CustomAfter*` and the SDK's `*TargetsPath` hooks) are imports of their value, from a project file, `Directory.Build.rsp` or the environment (#2626). NuGet `fallbackPackageFolders` make names private (#2627).
- `MSBuild.rsp` and `Directory.Build.rsp` in a project's directory and above it, and `Directory.Solution.targets`, are judged.
- The `<project>.*.props` and `.targets` files imported from the extensions directory are judged, in `obj/` and in the directories that `MSBuildProjectExtensionsPath`, `BaseIntermediateOutputPath`, `ArtifactsPath` or `UseArtifactsOutput` give; the `*.nuget.g.*` files restore generates are not. A directory that cannot be worked out, or one of these properties set from the environment or a response file, is private.
- A user or repository `NuGet.Config` that exists but cannot be read leaves the routing undetermined.
- Gradle subprojects named by a literal `include`, and their parents, are judged; a computed `include` or a `buildFileName` assignment is private (#2623).
- A pip or uv constraint or requirement file named by an operator setting is judged by content. A URL, or a file that is not found, is private.
- Maven: `MAVEN_ARGS`, `MAVEN_CONFIG` and `.mvn/maven.config` are private when they name another settings file or POM (`-f`, `--file`), in any spelling Maven's parsers accept. Argument files, JVM options files (`-XX:VMOptionsFile`, `-Xoptionsfile`), `MAVEN_BASEDIR`, and a system property moving where settings are read from (such as `user.home` or `maven.conf`) are private too, in those or in the JVM options (`MAVEN_OPTS`, `MAVEN_DEBUG_OPTS`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `OPENJ9_JAVA_OPTIONS`, `IBM_JAVA_OPTIONS`, `.mvn/jvm.config`), read with quotes and escaping backslashes removed. `mavenrc` scripts and the user's and project's Maven 4 property files are judged likewise. A `mavenrc` script assigning an argument file to a variable is private too. Another `maven.repo.central` is another Central.
- Gradle: `gradle.user.home` or `user.home` set in `GRADLE_OPTS`, `JAVA_OPTS`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `OPENJ9_JAVA_OPTIONS` or `IBM_JAVA_OPTIONS`, or an argument or JVM options file there, is private.
- `BUNDLE_GEMFILE` is ignored when the manifest is known.
- A name-only call given `path` is judged by that manifest and the workspace root it inherits from (#2617).
- A documentation source request takes only a name the routing check returned as public, so a skipped check does not compile there.

> [!warning] Not covered
> Command-line flags, a parent POM that exists only in a repository, Gradle `buildSrc` and convention plugins, Maven extensions, custom MSBuild SDKs, SwiftPM `mirrors.json` and machine-wide NuGet configuration are not read.

> [!warning] Accepted limits
> - A `PIP_CONSTRAINT`, `PIP_REQUIREMENT` or `UV_CONSTRAINT` that is a URL, or a relative file found neither in the project directory nor above it, leaves all PyPI packages of the project unchecked, uv and Poetry projects included. An absolute path to a readable file fixes it.
> - A guarded MSBuild import of a file that a build script creates later is not seen until the file exists.
> - A toolset value that is a `;` list or a relative path with `..` is not modelled, unless the property ends in `Path` or `Dir`.
> - When a shared MSBuild import depends on the project, one private project makes name-only and shared-manifest calls private for the whole workspace.
> - Assignments made by files that the projects below a shared manifest import themselves are not collected.

### NFR-SEC-008

Manifest and lockfile reads keep spec 109's containment (workspace root, no symlinks, capped reads, 4096-byte argument bound, no absolute paths in output). Phase 1 reads no local package cache (NC-1).

Routing detection MAY read project configuration in ancestor directories above the workspace root (up to `MAX_CONFIG_ANCESTOR_DEPTH`), and operator configuration outside the project: under `$HOME`, in directories named by environment variables (such as `CARGO_HOME`, `MAVEN_HOME`, `GRADLE_USER_HOME`) and in system locations such as `/etc` (approved by the user). These reads serve routing only: nothing read is logged or returned, only the private/public verdict. They are capped, follow a symlink only to a regular file, never block on a special file, and treat anything unreadable as private.

### NFR-SEC-009

No new cryptography dependency without post-quantum support; `ring` stays absent from the dependency tree. Any new dependency (HTML conversion, decompression) passes `cargo deny check`.

### NFR-PERF-001

A documentation request SHALL make at most 3 HTTP requests (redirect hops excluded) when online, except NuGet, which SHALL make at most 6 (5 for an explicit version; approved by the user, #2622). Mutable inputs (those carrying yanked, deprecated, retracted or listed state) MAY be revalidated on every call. A request makes 0 requests only when every input is an immutable cached body. Every successful answer that read a document states `retrieved_at`. The feature reuses the existing cache, concurrency limit and call timeout of spec 109, and respects registry rate limits.

### NFR-REL-001

A failed, partial or filtered answer SHALL never look like a complete one: truncation, removed content and missing fields are stated.

## 5. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|----------------|
| Documentation request | What the agent asks for | ecosystem or manifest path, package, optional version, optional section selection |
| Version selection | How the version was chosen | requested, served, method, exactness |
| Library record | Metadata of one release | description, links, deprecation or yanked state when known |
| Document | Sanitised README of one release | source URL, retrieval time, section list, content parts |
| Availability | Why content is or is not present | `available`, `links_only`, `not_published`, `unsupported`, `private_source` |

## 6. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| Lockfile version has no published README | `not_published`; no other version's text |
| Explicit version differs from the locked one | Served as asked; the locked version is also reported in `locked` |
| Version string that could alter a request (`..`, `?`, `#`, `%`, `\`, whitespace) | `invalid_input`, no request |
| Yanked or retracted version in use | Served, with the yanked state reported |
| No lockfile, or a text-only context | Selection per FR-002, method stated |
| Package declared twice with different requirements | Candidates listed (FR-003) |
| Local path or git dependency | `private_source`; no public lookup by name |
| README is RST or HTML | Returned as sanitised text; format stated |
| README is empty after sanitisation | `not_published`, `note: empty_after_sanitizing` |
| README text imitates the content delimiter or system instructions | Stays inside the untrusted field as data |
| Unknown section identifier | `invalid_input` |
| Redirect to a host outside the allow-list | Request refused, reported as unavailable |
| Response above the body or document cap | `too_large` |
| Rate limited or beta API changed shape | Reported as unavailable, never as absent |
| Offline and not cached | `docs_unavailable`, "unavailable offline" |
| Offline and cached | Served with the original `retrieved_at` |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | Live MCP session returns a `release` README for a locked, non-latest version in Cargo, PyPI, Go and NuGet | 4/4 |
| SC-002 | Ecosystems giving the availability stated in FR-007 | 15/15 |
| SC-003 | Responses whose served version differs from the requested one without an explicit label | 0 |
| SC-004 | Adversarial fixtures (invisible and tag characters, hidden comments, delimiter forgery, `javascript:` and `data:` links, oversize input) passing sanitisation and cap tests | 100% |
| SC-005 | Requests to public hosts for privately routed packages | 0, outside the residuals of NFR-SEC-007 |

## 8. Agent Boundaries

### Always (without asking)
- Run the full check suite from `.claude/rules/branching.md`.
- Put shared fetching and sanitisation where other adapters can reuse it, not per ecosystem.
- Verify each documentation source against the live registry before a PR.

### Ask First
- Adding a dependency or a host to the allow-list.
- Reading anything outside the workspace root.
- Downloading package archives.

### Never
- Call a third-party documentation or LLM service, or require an account or key.
- Fetch a publisher-supplied URL, or execute or extract package content.
- Put publisher text into tool descriptions or server instructions.
- Edit `crates/deps-zed`.

## 9. Open Questions

None. Resolved by the user:

- **NC-1**: no local package caches in Phase 1.
- **NC-2**: section list and section fetch only.
- **NC-3**: npm returns links and the packument README labelled `package_level`, with a 4 MiB cap on the README. The exact README from the tarball is Phase 2.

### Known limitations (follow-up issues)

| Issue | Limitation |
|-------|------------|
| #2640 (rest) | Operator indexes are queried anonymously, and only as a sole replacement, for PyPI, Dart, Composer, Bundler and Maven; not for Gradle, and in `deps-mcp` only by `resolve_latest` ([[109-mcp-server/spec#FR-021|109 FR-021]]), and an index that needs credentials gives no data ([[109-mcp-server/spec#FR-020|109 FR-020]]) |
| #2641 | Other PyPI operator settings than a sole replacement index stay unresolved |

#2606 is resolved, and #2636 and #2637 are reflected in NFR-SEC-002. #2614-#2617, #2622-#2624, #2626 and #2627 are resolved by [[110-mcp-library-docs/changes/archive/2026-12-23-routing-batch|delta 2026-12-23]].

## 10. See Also

- [[109-mcp-server/spec|109 MCP server]] - tool surface, containment and failure model
- [[109-mcp-server/plan|109 plan]]
- [[constitution]] - project principles
- [[MOC-specs]] - all specifications
