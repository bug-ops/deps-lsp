---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-22
status: merged
related:
  - "[[110-mcp-library-docs/spec|spec]]"
---

# Delta: private routing and sanitizer

## ADDED

- FR-001 `unlisted` output field (#2603).
- `private_source` failure of `resolve_latest` (#2600).

## MODIFIED

### FR-001 (output fields)

Old:

> `yanked`, `note` (`request_budget`,

New:

> `yanked`, `unlisted`, `note` (`request_budget`,

### FR-001 (`unlisted`, `omitted_fields`)

Old:

> Fields without a value are absent.

New:

> Fields without a value are absent.
>
> - `unlisted` is set when the registry says whether the publisher withdrew the release from its version lists while it stays installable (NuGet); absent when the ecosystem has no such state or it was not read.
> - `omitted_fields` names what was not read (a parent document, or a request over the limit or that failed), so an absent value says nothing about it. It can hold `deprecation` and `unlisted`; `deprecation` is not listed when the answer supplies it.

### FR-007 (NuGet status)

Old:

> it is not fetched, `note` is `request_budget` and `omitted_fields` contains `readme`.

New:

> it is not fetched, `note` is `request_budget` and `omitted_fields` contains `readme`.
>
> NuGet `unlisted` and deprecation are read from the registration index (and one page of it when not inline) with what the request limit leaves after the nuspec and readme; unread or failed, they are listed in `omitted_fields` and the call still succeeds. A cold and a warm call can therefore differ. Any spelling of a NuGet version resolves to its release.

### FR-010 (403)

Old:

> never as "no README" or "no such package".

New:

> never as "no README" or "no such package".
>
> Only 404 and 410 say that a document is not there. A 403 is a refusal and is reported as `docs_unavailable`, except for the crates.io README object store (`static.crates.io`), which answers 403 for a missing object.

### FR-011 (`private_source`)

Old:

> except for Go private-module routing (#2599, approved by the user):
>
>

New:

> except for private-source routing (approved by the user):
>
>

### FR-011 (`resolve_latest`)

Old:

> - an existing but unreadable `$GOENV` forbids public lookup, also for `go.mod` analysis in `deps-lsp`, `deps-cli` and `check_manifest`.

New:

> - an existing but unreadable `$GOENV` forbids public lookup, also for `go.mod` analysis in `deps-lsp`, `deps-cli` and `check_manifest`;
> - outside Go, `resolve_latest` fails as `private_source` for a name that project or operator configuration routes elsewhere, or whose routing cannot be determined (NFR-SEC-007, #2600). This includes users behind a corporate mirror, for whom public packages are refused too.

### Amendments to spec 109

Old:

> See [[109-mcp-server/changes/archive/2026-12-17-library-docs|the 109 delta]].

New:

> See [[109-mcp-server/changes/archive/2026-12-17-library-docs|the 109 delta]]. The `private_source` failure kind was added later: [[109-mcp-server/changes/archive/2026-12-22-private-routing|delta]].

### NFR-SEC-002 (sanitizer rules)

Old:

> Returned publisher text SHALL have removed: C0/C1 control characters and ANSI sequences (newline and tab excepted), zero-width and other invisible characters, variation selectors, bidirectional controls, Unicode tag characters, HTML comments, script, style and visually hidden HTML, `data:` URIs, and image or other auto-loading references. Removal applies to text inside code blocks too. Sanitisation SHALL happen after entity decoding and before sectioning and capping.
>
> As a last step that does not depend on code detection, every `<` followed by a letter, `/`, `!` or `?` and every `![` and `]:` SHALL be defused with one space, code included, so no tag, image or link reference definition survives (`Vec<T>` reads `Vec< T>`). Removals are counted in `removed_content`.

New:

> Returned publisher text SHALL have removed: C0/C1 control characters and ANSI sequences (newline and tab excepted), zero-width and other invisible characters, variation selectors, bidirectional controls, Unicode tag characters, HTML comments, script, style and visually hidden HTML, `data:` URIs, and image or other auto-loading references. Removal applies to text inside code blocks too. Sanitisation SHALL happen after entity decoding and before sectioning and capping.
>
> As a last step that does not depend on code detection, every `<` followed by a letter, `/`, `!` or `?` and every `![` and `]:` SHALL be defused with one space, code included, so no tag, image or link reference definition survives (`Vec<T>` reads `Vec< T>`). Removals are counted in `removed_content`.
>
> Hidden HTML means: an element with `hidden`, `popover`, `aria-hidden="true"`, or a style of `display:none`, `visibility:hidden` or a zero or negative `font-size` or `opacity` (also in the `font` shorthand); `<datalist>`; `<dialog>` without `open`. Its content goes with it.
>
> - A self-closing tag closes itself only for `svg` and `math`. `aria-hidden` does not count on a self-closing tag, so the text after `<i aria-hidden="true"/>` stays.
> - A hidden element without an end tag hides the rest of the text, unless HTML's implied end is certain: it is the only hiding element of the document and nothing in it is unreadable or doubtful (#2605, narrowed; approved by the user).
> - Known HTML tags that carry nothing are dropped where no text is lost; `code`, `del`, `pre`, `sub` and `sup` stay (defused), and a `<pre>` block in Markdown is not split into sections.
>
> > [!warning] Not every browser-hidden shape is removed
> > Several HTML shapes still return hidden text (#2616). Only the self-closing form was fixed with this change (approved by the user).

### NFR-SEC-006 (bare URLs)

Old:

> Any other link keeps its text only.

New:

> Any other link keeps its text only. A bare `http`, `https`, `ftp` or `www.` URL with userinfo, which a renderer would link, is split with a space before the `@`, also inside code.

### NFR-SEC-007 (routing; replaces the accepted deviations #2600 and #2602)

Old:

> With `path`, routing comes from the manifest and from project configuration: Maven `<repositories>` other than Central, a Gradle `maven`, `ivy` or `flatDir` repository, or a Cargo `replace-with` or `include` answers `private_source`. One private declaration of a name makes it private.
>
> > [!warning] Deviations accepted by the user
> > - Without `path`, outside Go, routing is by name only, as in `resolve_latest`: workspace and operator routing is not evaluated and the name reaches the default public registry (#2600).
> > - Operator-level settings (Maven `settings.xml`, Gradle init scripts, `pip.conf`, `PIP_INDEX_URL` and the like) are not read, with or without `path` (#2602).

New:

> The verdict comes from what a package manager would read: the manifest, project configuration, and the operator's environment variables and user- and machine-level configuration (Cargo, npm, Python, Bundler, Dart, Composer, NuGet, Maven and Gradle settings, mirrors, init scripts and the like). Without `path` it is judged from the workspace root and the directories above it, and a name that a manifest in the workspace root declares privately, or an unreadable root manifest, makes it private. Go keeps its own `GOPRIVATE`/`GOPROXY` rules (FR-011). One private declaration of a name makes it private.
>
> - Any extra repository, index or feed makes every name of that ecosystem private (for example a Maven or Gradle repository, a pip `extra-index-url`, a Composer `vcs` entry, an enabled NuGet source other than nuget.org, Cargo `replace-with` or `include`).
> - A file of a shape that is not understood keeps the name private.
> - A file that pulls in another one keeps the name private, unless the path is written out and leads to a file inside the workspace, which is then judged the same way (local MSBuild imports, Gradle applied scripts; approved by the user). `$rootDir`, `$projectDir`, `$(MSBuildThisFileDirectory)` and their equivalents count as written out (approved by the user). Computed or remote targets are unread and so private.
> - A documentation source request takes only a name the routing check returned as public, so a skipped check does not compile there.
>
> > [!warning] Not covered
> > Command-line flags, a parent POM that exists only in a repository, Gradle `buildSrc` and convention plugins, Maven extensions, custom MSBuild SDKs, SwiftPM `mirrors.json` and machine-wide NuGet configuration are not read. Further residuals:
> > - #2617: a name-only call does not see configuration below the workspace root.
> > - #2623: a repository declared only in a Gradle subproject build script can be missed.
> > - #2626: MSBuild property-hooked imports and tool paths set in the environment are not read.
> > - #2627: NuGet `fallbackPackageFolders` are ignored.
> > - #2624: computed MSBuild imports refuse public packages (safe side).
> > - #2615: some routing in project files is lost by the ecosystem parsers.
> > - #2614: `check_manifest`, `deps-lsp` and `deps-cli` do not apply operator routing; this requirement covers `resolve_latest` and `library_docs` only.

### NFR-SEC-008 (operator configuration)

Old:

> up to `MAX_CONFIG_ANCESTOR_DEPTH`) and in the Cargo home (approved by the user). Only the private/public verdict leaves these reads.

New:

> up to `MAX_CONFIG_ANCESTOR_DEPTH`), and operator configuration outside the project: under `$HOME`, in directories named by environment variables (such as `CARGO_HOME`, `MAVEN_HOME`, `GRADLE_USER_HOME`) and in system locations such as `/etc` (approved by the user). These reads serve routing only: nothing read is logged or returned, only the private/public verdict.

### Known limitations (#2600, #2602, #2603, #2604, #2605, #2607, #2608 addressed)

Old:

> ### Known limitations (follow-up issues)
>
> | Issue | Limitation |
> |-------|------------|
> | #2600 | Name-only routing outside Go ignores workspace and operator configuration |
> | #2602 | Routing from environment, user configuration and indirect files is not read |
> | #2603 | NuGet version spelling is not normalized; deprecation is not reported |
> | #2604 | A 403 on a JSR or POM file is reported as `version_not_found` |
> | #2605 | The sanitizer over-removes after an unclosed hidden element and leaves empty tags |
> | #2606 | A 304 retrieval time is not persisted; npm extract on 429/5xx |
> | #2607 | At `trace` level rmcp logs tool results, publisher text included |
> | #2608 | Composer metadata expansion gaps and memory use |

New:

> ### Known limitations (follow-up issues)
>
> | Issue | Limitation |
> |-------|------------|
> | #2606 | A 304 retrieval time is not persisted; npm extract on 429/5xx |
> | #2614 | Operator routing is not applied by the parsers used by `check_manifest`, `deps-lsp` and `deps-cli` |
> | #2615 | Some project-file routing is lost by the parsers and config readers |
> | #2616 | The sanitizer returns browser-hidden text for several HTML shapes |
> | #2617 | Name-only calls do not see routing configuration below the workspace root |
> | #2622 | Without `version`, an unlisted NuGet release can be picked as the latest |
> | #2623 | A private repository in a Gradle subproject build script can be missed |
> | #2624 | Computed MSBuild imports refuse public NuGet packages |
> | #2626 | MSBuild property-hooked imports and environment tool paths are not read |
> | #2627 | NuGet `fallbackPackageFolders` are ignored |

### SC-005

Old:

> | 0 |

New:

> | 0, outside the residuals of NFR-SEC-007 |

## REMOVED

- NFR-SEC-007 accepted deviations: name-only routing by name only (#2600) and operator settings not read (#2602).
- Known limitations #2600, #2602, #2603, #2604, #2605, #2607 and #2608, addressed by this change.

## Deviations

All approved by the user:

- Operator configuration outside the project is read for routing verdicts (NFR-SEC-008).
- `resolve_latest` fails as `private_source`, also for corporate-mirror users (FR-011, NFR-SEC-007).
- Local MSBuild imports and Gradle applied scripts are read.
- `$rootDir`, `$projectDir`, `$(MSBuildThisFileDirectory)` and equivalents count as written out.
- #2605 item 1 is narrowed: the implied end of a hidden element is taken only when certain.
- Only the self-closing hidden sanitizer form is fixed here; the other shapes are #2616.
