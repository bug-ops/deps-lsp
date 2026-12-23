---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-23
status: merged
related:
  - "[[110-mcp-library-docs/spec|spec]]"
---

# Delta: routing batch

Changes to [[110-mcp-library-docs/spec|spec 110]] from branch `2616-routing-batch`.

## ADDED

- NFR-SEC-002 and NFR-SEC-007 rules for removal nesting and computed MSBuild imports, with their accepted limits (text under MODIFIED).

## MODIFIED

### FR-001

Old:

`note` (`request_budget`, `empty_after_sanitizing`)

New:

`note` (`empty_after_sanitizing`)

### FR-001

Old:

(a parent document, or a request over the limit or that failed)

New:

(a parent document, or a request that failed)

### FR-004

Old:

`not_published`, emptied by sanitizing, or omitted for the request limit)

New:

`not_published`, or emptied by sanitizing)

### FR-007

Old:

| NuGet | README, `release` | flat-container nuspec and readme; `not_published` without a request when the nuspec declares none; omitted on the cold path (below) | - |

New:

| NuGet | README, `release` | flat-container nuspec and readme; `not_published` without a request when the nuspec declares none; without a version or requirement the newest **listed** release (below) | - |

### FR-007

Old:

On a NuGet call that has to resolve the service index and the version list first, the README would be a fourth request: it is not fetched, `note` is `request_budget` and `omitted_fields` contains `readme`.

NuGet `unlisted` and deprecation are read from the registration index (and one page of it when not inline) with what the request limit leaves after the nuspec and readme; unread or failed, they are listed in `omitted_fields` and the call still succeeds. A cold and a warm call can therefore differ. Any spelling of a NuGet version resolves to its release.

New:

WHEN a NuGet call has neither a version nor a requirement THE SYSTEM SHALL order the flat-container versions (stable newest first, then prereleases), read the registration index and serve the first candidate proven listed. A candidate absent from the index is not proven listed. A further external page is read only while two requests stay free for the nuspec and readme (one page on a cold call, two on a warm one). A registration index or page that cannot be read fails as `docs_unavailable`; the call never steps over to an older release because of it. A requirement or an explicit version is selected as before, without skipping unlisted releases.

NuGet `unlisted` and deprecation are read from the registration index (and one page of it when not inline); unread or failed, they are listed in `omitted_fields` and the call still succeeds. Any spelling of a NuGet version resolves to its release.

> [!note] Accepted limits
> Without `version`, a NuGet call fails as `version_unselectable` when every release is unlisted ("every release of this package is unlisted; pass `version`") or when no listed release is found within the request limit ("no listed release found within the request limit; pass `version`"). Passing `version` works in both cases.

### FR-011

Old:

- outside Go, `resolve_latest` fails as `private_source` for a name that project or operator configuration routes elsewhere, or whose routing cannot be determined (NFR-SEC-007, #2600). This includes users behind a corporate mirror, for whom public packages are refused too.

New:

- outside Go, `resolve_latest` fails as `private_source` for a name that project or operator configuration routes elsewhere, or whose routing cannot be determined (NFR-SEC-007, #2600). This includes users behind a corporate mirror, for whom public packages are refused too.
- `deps-lsp`, `deps-cli` and `check_manifest` report packages that an operator setting redirects as unchecked, which `--fail-on unchecked` counts, with a notice naming the setting ([[109-mcp-server/spec#FR-020|109 FR-020]], #2614; approved by the user).

### NFR-SEC-002

Old:

Hidden HTML means: an element with `hidden`, `popover`, `aria-hidden="true"`, or a style of `display:none`, `visibility:hidden` or a zero or negative `font-size` or `opacity` (also in the `font` shorthand); `<datalist>`; `<dialog>` without `open`. Its content goes with it.

New:

Hidden HTML means: an element with `hidden`, `popover`, `aria-hidden="true"`, or a style of `display:none`, `visibility:hidden` or a zero or negative `font-size` or `opacity` (also in the `font` shorthand); `<datalist>`; `<dialog>` without `open`. Its content goes with it. Tags and attributes are read by the HTML tokenizer's rules (separators are space, tab, LF, FF, CR and `/`). In doubt the sanitizer removes more text, never less.

### NFR-SEC-002

Old:

> [!warning] Not every browser-hidden shape is removed
> Several HTML shapes still return hidden text (#2616). Only the self-closing form was fixed with this change (approved by the user).

New:

Inside a removal:

- `script`, `style`, `textarea`, `title`, `xmp`, `iframe`, `noembed`, `noframes` and `noscript` run to their own end tag; `plaintext` never ends.
- The elements opened inside are tracked. An end tag closes its element, the hidden one included, only when nothing open above it blocks it: any HTML "special" element, `svg` or `math` blocks an inline or unknown element; `table`, cells, `caption`, `object`, `marquee`, `applet`, `template`, `select`, `svg` and `math` block a block-level one; `li` is also blocked by `ol` and `ul`, `p` by `button`; a `table` or a part of one by a nested `table` or `template`; a table part outside any table by any hidden element inside it. A parent's end tag never implies the end of a hidden element when the parent is `svg` or `math`.
- A `</form>` is not blocked by what the form holds. A hidden form stays removed only while something it does not close is open.
- A removal that starts in code also counts the tags in that code, and ends with the code only where a renderer certainly reads it as code.

> [!warning] Accepted limits
> The sanitizer is neither a CommonMark block parser nor a tree builder and reads no stylesheet. Not every browser-hidden shape is removed, and some valid markup loses visible text, such as nested hidden elements with omitted end tags (#2637).

### NFR-SEC-007

Old:

Go keeps its own `GOPRIVATE`/`GOPROXY` rules (FR-011).

New:

Go keeps its own `GOPRIVATE`/`GOPROXY` rules (FR-011). The same operator evidence applies to the parsers of PyPI, Bundler, Dart, Composer, Maven and Gradle ([[109-mcp-server/spec#FR-020|109 FR-020]]).

### NFR-SEC-007

Old:

- A file that pulls in another one keeps the name private, unless the path is written out and leads to a file inside the workspace, which is then judged the same way (local MSBuild imports, Gradle applied scripts; approved by the user). `$rootDir`, `$projectDir`, `$(MSBuildThisFileDirectory)` and their equivalents count as written out (approved by the user). Computed or remote targets are unread and so private.

New:

- A file that pulls in another one keeps the name private, unless the path leads to a file inside the workspace, which is then judged the same way (local MSBuild imports, Gradle applied scripts; approved by the user). `$rootDir`, `$projectDir`, `$(MSBuildThisFileDirectory)` and their equivalents count as written out (approved by the user). Remote targets, and computed ones outside the MSBuild rules below, are unread and so private.
- Computed MSBuild imports are judged (#2624):
  - `MSBuildThisFileDirectory`, `MSBuildProjectDirectory`, `GetDirectoryNameOfFileAbove`, `GetPathOfFileAbove` and `[System.IO.Path]::Combine` of one of the two directory properties with literal parts are evaluated.
  - A missing file is no import only when the import's own `Condition` is exactly `Exists()` of the same path and the file is surely absent.
  - A shared manifest or name-only call that reaches a project-dependent import is judged once per project directory below the workspace root; assignments are never merged, the first non-public verdict wins, and no project found is private.
  - A non-reserved property in a file name needs something written before it; every file below that directory with the written suffix is judged. Assigned values must be plain names. A property ending in `Path` or `Dir`, an environment variable of that name, a `Directory.Build.rsp` setting or a late assignment makes it private.
  - A cap reached (4096 directories, 512 projects, 64 listed directories), a listing gap or a symlinked directory is private.
- MSBuild import hooks (`DirectoryPackagesPropsPath`, `DirectoryBuild*Path`, `CustomBefore*`, `CustomAfter*` and the SDK's `*TargetsPath` hooks) are imports of their value, from a project file, `Directory.Build.rsp` or the environment (#2626). NuGet `fallbackPackageFolders` make names private (#2627).
- Gradle subprojects named by a literal `include`, and their parents, are judged; a computed `include` or a `buildFileName` assignment is private (#2623).
- A pip or uv constraint or requirement file named by an operator setting is judged by content. A URL, or a file that is not found, is private.
- `MAVEN_OPTS` counts only for `maven.repo.central`, `MAVEN_ARGS` and `maven.config` only for their settings-file options, and `BUNDLE_GEMFILE` is ignored when the manifest is known.
- A name-only call given `path` is judged by that manifest and the workspace root it inherits from (#2617).

### NFR-SEC-007

Old:

> [!warning] Not covered
> Command-line flags, a parent POM that exists only in a repository, Gradle `buildSrc` and convention plugins, Maven extensions, custom MSBuild SDKs, SwiftPM `mirrors.json` and machine-wide NuGet configuration are not read. Further residuals:
> - #2617: a name-only call does not see configuration below the workspace root.
> - #2623: a repository declared only in a Gradle subproject build script can be missed.
> - #2626: MSBuild property-hooked imports and tool paths set in the environment are not read.
> - #2627: NuGet `fallbackPackageFolders` are ignored.
> - #2624: computed MSBuild imports refuse public packages (safe side).
> - #2615: some routing in project files is lost by the ecosystem parsers.
> - #2614: `check_manifest`, `deps-lsp` and `deps-cli` do not apply operator routing; this requirement covers `resolve_latest` and `library_docs` only.

New:

> [!warning] Not covered
> Command-line flags, a parent POM that exists only in a repository, Gradle `buildSrc` and convention plugins, Maven extensions, custom MSBuild SDKs, SwiftPM `mirrors.json` and machine-wide NuGet configuration are not read.

> [!warning] Accepted limits
> - A `PIP_CONSTRAINT`, `PIP_REQUIREMENT` or `UV_CONSTRAINT` that is a URL, or a relative file found neither in the project directory nor above it, leaves all PyPI packages of the project unchecked, uv and Poetry projects included. An absolute path to a readable file fixes it.
> - A guarded MSBuild import of a file that a build script creates later is not seen until the file exists.
> - A toolset value that is a `;` list or a relative path with `..` is not modelled, unless the property ends in `Path` or `Dir`.
> - When a shared MSBuild import depends on the project, one private project makes name-only and shared-manifest calls private for the whole workspace.
> - Assignments made by files that the projects below a shared manifest import themselves are not collected.

### NFR-PERF-001

Old:

A documentation request SHALL make at most 3 HTTP requests (redirect hops excluded) when online.

New:

A documentation request SHALL make at most 3 HTTP requests (redirect hops excluded) when online, except NuGet, which SHALL make at most 6 (5 for an explicit version; approved by the user, #2622).

### plan section 2

Old:

| NuGet | 3 | 3 (README omitted while the service index is cold) |

New:

| NuGet | 5 | 6 (requirement or newest listed release) |

## REMOVED

- `library_docs` `note: request_budget` and the cold-path README omission (#2622).
- Known-limitation rows #2614-#2617, #2622-#2624, #2626, #2627.

## Deviations

- Static Go spelling list (22 names, export and index of 2026-12-22) instead of an "unconfirmed" output (#2619, user decision). Names published later are not covered; with no module index the list is unused.
- Implied-end removals keep the #2605 transparency rule, not the blocker table; `CLOSED_WITH_PARENT` elements are popped only when certain; an element's own end tag is ignored while something inside outlives it.
- Code certainty decides whether a removal ends with its code block; an unpaired opener in a quoted or list-item fence still cuts the rest.
- MSBuild: one verdict per project and a listing cap of 64 replace merged assignments; a `Path`/`Dir` property is private even when assigned.
- A missing absolute constraint file is private too.
- A user-profile NuGet config is lost only when it exists.
