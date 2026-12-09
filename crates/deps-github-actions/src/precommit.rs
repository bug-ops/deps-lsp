//! `.pre-commit-config.yaml` parser (#575, spec 044).
//!
//! Lives in this crate, not in `deps-precommit`, because the pre-commit ecosystem is a
//! [`crate::GitTagsFlavor`] of [`crate::GithubActionsEcosystem`]: a `repos[]` entry is an
//! `owner/repo@rev` pin like a workflow `uses:` step and reuses its dependency type, pin
//! classification and SHA-comment handling. `deps-precommit` depends on this crate.
//!
//! Only `https://github.com/<owner>/<repo>` repositories are resolvable. `local`, `meta` and
//! every other host or URL shape are skipped without error; a GitHub entry whose `repo` or
//! `rev` is missing, empty or not a string, and a `repos` value or entry of the wrong shape, are
//! skipped with a warning and reported as invalid declarations.

use crate::parser::{RefSite, build_ref_dependency, misshapen_declarations, sort_by_position};
use crate::types::UsesTarget;
use crate::types::{GithubActionsDependency, GithubActionsParseResult, LockCoverage};
use deps_core::lsp_helpers::{
    CommentStyle, LineOffsetTable, MarkedScalar, byte_span_to_range, is_plain_null,
};
use deps_core::parser::DependencySource;
use deps_core::yaml_walk::{FrameKind, FrameStack, ScalarPosition};
use deps_core::{DepsError, InvalidDeclarationOccurrence, InvalidDeclarationReason, Range, Result};
use url::Url;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;

const MANIFEST_LABEL: &str = ".pre-commit-config.yaml";
const HTTPS_SCHEME_PREFIX: &str = "https://";
const SHORT_HEX_REV_LENGTHS: std::ops::Range<usize> = 7..40;

/// What a YAML frame is in the pre-commit configuration's structure.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Anything the parser does not read.
    Other,
    /// The document's root mapping.
    Root,
    /// The `repos:` sequence.
    ReposSeq,
    /// One `repos[]` mapping.
    Entry,
}

/// The key of the pair whose value is being read.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Key {
    #[default]
    Other,
    Repos,
    Repo,
    Rev,
}

#[derive(Default)]
struct RawEntry {
    repo: Option<MarkedScalar>,
    rev: Option<MarkedScalar>,
    /// The entry's first key, where a malformed entry without a usable value is reported.
    first_key: Option<MarkedScalar>,
}

impl RawEntry {
    /// `repo: local` / `repo: meta`: never a pin, so it must not use the dependency limit.
    fn is_local_or_meta(&self) -> bool {
        self.repo
            .as_ref()
            .is_some_and(|repo| matches!(repo.text().trim(), "local" | "meta"))
    }
}

struct PreCommitReceiver {
    stack: FrameStack<Role, Key, ()>,
    entries: Vec<RawEntry>,
    /// The latest `repos:` key.
    repos_key: Option<MarkedScalar>,
    /// A wrong-shaped `repos` value or entry, with where to report it.
    misshapen: Vec<(&'static str, MarkedScalar)>,
}

impl PreCommitReceiver {
    /// Reports the pending `repos` value, or a `repos` entry, when its value is not a `kind`.
    fn check_container(&mut self, kind: FrameKind) {
        let Some(top) = self.stack.top() else {
            return;
        };
        let wrong = match (*top.role(), *top.pending_key()) {
            (Role::Root, Key::Repos) => kind != FrameKind::Sequence,
            (Role::ReposSeq, _) => kind != FrameKind::Mapping,
            _ => false,
        };
        if wrong && let Some(key) = &self.repos_key {
            self.misshapen.push(("repos", key.clone()));
        }
    }

    /// Reports a non-null scalar where the `repos` sequence or one of its entries is expected.
    fn check_scalar(&mut self, value: &MarkedScalar) {
        let Some(top) = self.stack.top() else {
            return;
        };
        if is_plain_null(value.style(), None, value.text()) {
            return;
        }
        match (*top.role(), *top.pending_key()) {
            (Role::Root, Key::Repos) => {
                if let Some(key) = &self.repos_key {
                    self.misshapen.push(("repos", key.clone()));
                }
            }
            (Role::ReposSeq, _) => self.misshapen.push(("repos", value.clone())),
            _ => {}
        }
    }

    fn child_role(&self, kind: FrameKind) -> Role {
        match (self.stack.top(), kind) {
            (None, FrameKind::Mapping) => Role::Root,
            (Some(top), FrameKind::Sequence)
                if *top.role() == Role::Root && *top.pending_key() == Key::Repos =>
            {
                Role::ReposSeq
            }
            (Some(top), FrameKind::Mapping) if *top.role() == Role::ReposSeq => Role::Entry,
            _ => Role::Other,
        }
    }

    fn push_container(&mut self, kind: FrameKind) {
        self.check_container(kind);
        let role = self.child_role(kind);
        if role == Role::Entry {
            self.entries.push(RawEntry::default());
        }
        self.stack.push(kind, role, ());
    }

    fn key_for(&self, name: &str) -> Key {
        match (self.stack.top_role_or(Role::Other), name) {
            (Role::Root, "repos") => Key::Repos,
            (Role::Entry, "repo") => Key::Repo,
            (Role::Entry, "rev") => Key::Rev,
            _ => Key::Other,
        }
    }

    fn record_value(&mut self, scalar: MarkedScalar) {
        let Some(top) = self.stack.top() else {
            return;
        };
        if *top.role() != Role::Entry {
            return;
        }
        let key = *top.pending_key();
        let Some(entry) = self.entries.last_mut() else {
            return;
        };
        match key {
            Key::Repo => entry.repo = Some(scalar),
            Key::Rev => entry.rev = Some(scalar),
            Key::Repos | Key::Other => {}
        }
    }
}

impl MarkedEventReceiver for PreCommitReceiver {
    fn on_event(&mut self, event: Event, marker: Marker) {
        match event {
            Event::MappingStart(..) => self.push_container(FrameKind::Mapping),
            Event::SequenceStart(..) => self.push_container(FrameKind::Sequence),
            Event::MappingEnd | Event::SequenceEnd => {
                self.stack.pop();
            }
            Event::Scalar(value, style, _anchor, _tag) => {
                if self.stack.scalar_position() == ScalarPosition::Key {
                    let key = self.key_for(&value);
                    let scalar = MarkedScalar::new(value, style, &marker);
                    if key == Key::Repos {
                        self.repos_key = Some(scalar);
                    } else if self.stack.top_role_or(Role::Other) == Role::Entry
                        && let Some(entry) = self.entries.last_mut()
                    {
                        entry.first_key.get_or_insert(scalar);
                    }
                    self.stack.observe_key(key);
                } else {
                    let scalar = MarkedScalar::new(value, style, &marker);
                    self.check_scalar(&scalar);
                    self.record_value(scalar);
                    self.stack.consume_value();
                }
            }
            Event::Alias(_) => self.stack.consume_value(),
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart
            | Event::DocumentEnd => {}
        }
    }
}

/// The `owner/repo` of an `https://github.com/<owner>/<repo>[.git][/]` URL, `None` for any
/// other host, scheme, userinfo, port, query, fragment or path depth. The scheme and host are
/// compared ignoring ASCII case and `www.github.com` is accepted, as pre-commit clones both.
fn github_repo_name(url: &str) -> Option<String> {
    let scheme_len = HTTPS_SCHEME_PREFIX.len();
    if !url
        .get(..scheme_len)?
        .eq_ignore_ascii_case(HTTPS_SCHEME_PREFIX)
    {
        return None;
    }
    let (host, path) = url.get(scheme_len..)?.split_once('/')?;
    if host.contains(['@', ':']) || !deps_core::github::is_github_host(host) {
        return None;
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    let path = path.strip_suffix(".git").unwrap_or(path);
    let (owner, repo) = path.split_once('/')?;
    let name = format!("{owner}/{repo}");
    (!repo.contains('/') && crate::is_valid_github_identity(&name)).then_some(name)
}

/// Whether `scalar` is a plain YAML number, boolean or null, which pre-commit rejects where a
/// string is required (`rev: 12`, `rev: 24.1`, `rev:`).
fn is_plain_non_string(scalar: &MarkedScalar) -> bool {
    let text = scalar.text();
    scalar.is_plain()
        && (matches!(
            text,
            "" | "~"
                | "null"
                | "Null"
                | "NULL"
                | "true"
                | "True"
                | "TRUE"
                | "false"
                | "False"
                | "FALSE"
        ) || (text.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
            && text.parse::<f64>().is_ok()))
}

fn is_short_hex(rev: &str) -> bool {
    SHORT_HEX_REV_LENGTHS.contains(&rev.len()) && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The trimmed byte span of `scalar` and its trimmed text.
// `span_start` is re-anchored over leading whitespace of the located span, which `trim_start`
// cuts only at char boundaries.
fn trimmed_span(
    scalar: &MarkedScalar,
    content: &str,
    line_table: &LineOffsetTable,
) -> Option<(usize, usize, String)> {
    let (raw_start, raw_end) = scalar.span(content, line_table)?;
    let text = scalar.text();
    let leading = text.len() - text.trim_start().len();
    let trailing = text.len() - text.trim_end().len();
    Some((
        raw_start + leading,
        raw_end.saturating_sub(trailing),
        text.trim().to_owned(),
    ))
}

/// Why a `repos[]` entry that should have been a pin was rejected; reported as an invalid
/// declaration.
enum Rejection {
    /// A missing, non-string or empty `repo` or `rev`; counted for the warning.
    Malformed,
    /// A `repo` or `rev` whose value cannot be located in the document (an escaped quoted
    /// scalar), so its span cannot be edited or checked.
    Unlocatable(UnlocatableField),
}

/// The scalar of an entry that [`Rejection::Unlocatable`] could not locate.
#[derive(Clone, Copy)]
enum UnlocatableField {
    Repo,
    Rev,
}

fn rejection_occurrence(
    rejection: Rejection,
    entry: &RawEntry,
    content: &str,
    line_table: &LineOffsetTable,
) -> InvalidDeclarationOccurrence {
    match rejection {
        Rejection::Malformed => malformed_occurrence(entry, content, line_table),
        Rejection::Unlocatable(field) => {
            let scalar = match field {
                UnlocatableField::Repo => entry.repo.as_ref(),
                UnlocatableField::Rev => entry.rev.as_ref(),
            };
            InvalidDeclarationOccurrence {
                range: scalar
                    .or(entry.first_key.as_ref())
                    .map(|scalar| scalar.range_or_line(content, line_table))
                    .unwrap_or_default(),
                key: entry
                    .repo
                    .as_ref()
                    .map_or_else(|| "repos".to_owned(), |repo| repo.text().trim().to_owned()),
                reason: InvalidDeclarationReason::UnsupportedValue,
            }
        }
    }
}

/// Where and under which name a malformed entry is reported: its `repo`, else its `rev`, else
/// its first key.
fn malformed_occurrence(
    entry: &RawEntry,
    content: &str,
    line_table: &LineOffsetTable,
) -> InvalidDeclarationOccurrence {
    // A null value's marker sits past the entry, so it cannot locate it.
    let present = |scalar: &&MarkedScalar| !is_plain_null(scalar.style(), None, scalar.text());
    let at = entry
        .repo
        .as_ref()
        .filter(present)
        .or_else(|| entry.rev.as_ref().filter(present))
        .or(entry.first_key.as_ref());
    InvalidDeclarationOccurrence {
        range: at
            .and_then(|scalar| scalar.range(content, line_table))
            .unwrap_or_default(),
        key: entry
            .repo
            .as_ref()
            .filter(|repo| !is_plain_non_string(repo) && !repo.text().trim().is_empty())
            .map_or_else(|| "repos".to_owned(), |repo| repo.text().trim().to_owned()),
        reason: InvalidDeclarationReason::MissingCoordinate,
    }
}

/// `Ok(None)` for an entry that is deliberately not a GitHub pin (`local`, `meta`, another
/// host); `Err` for a malformed or unlocatable one.
fn build_dependency(
    content: &str,
    line_table: &LineOffsetTable,
    entry: &RawEntry,
) -> std::result::Result<Option<GithubActionsDependency>, Rejection> {
    let repo = entry
        .repo
        .as_ref()
        .filter(|repo| !is_plain_non_string(repo) && !repo.text().trim().is_empty())
        .ok_or(Rejection::Malformed)?;
    let Some((name_start, name_end, repo_text)) = trimmed_span(repo, content, line_table) else {
        return if github_repo_name(repo.text().trim()).is_some() {
            Err(Rejection::Unlocatable(UnlocatableField::Repo))
        } else {
            Ok(None)
        };
    };
    let Some(name) = github_repo_name(&repo_text) else {
        tracing::debug!("skipping a pre-commit repository that is not an https GitHub URL");
        return Ok(None);
    };
    let name_range = byte_span_to_range(content, line_table, name_start, name_end);

    let rev = entry
        .rev
        .as_ref()
        .filter(|rev| !is_plain_non_string(rev))
        .ok_or(Rejection::Malformed)?;
    let Some((ref_start, _, ref_text)) = trimmed_span(rev, content, line_table) else {
        return Err(Rejection::Unlocatable(UnlocatableField::Rev));
    };
    if ref_text.is_empty() {
        return Err(Rejection::Malformed);
    }
    if is_short_hex(&ref_text) {
        return Ok(Some(non_resolvable(name, name_range, rev.is_plain())));
    }
    Ok(Some(build_ref_dependency(&RefSite {
        content,
        line_table,
        name,
        name_range,
        ref_text,
        ref_start,
        line: rev.line(),
        style: rev.style(),
        is_plain_scalar: rev.is_plain(),
        accepted_comments: CommentStyle::ALL,
    })))
}

/// A short commit hash cannot be matched against tags, so it carries no version to check.
fn non_resolvable(
    name: String,
    name_range: Range,
    is_plain_scalar: bool,
) -> GithubActionsDependency {
    GithubActionsDependency {
        name: name.into(),
        name_range,
        version_req: None,
        version_range: None,
        pin: None,
        source: DependencySource::Registry,
        is_plain_scalar,
        is_last_on_line: true,
        target: UsesTarget::Action,
        called_path: None,
        lock: LockCoverage::Unmanaged,
    }
}

/// Parses a pre-commit configuration into one dependency per GitHub `repos[]` entry that has
/// a `rev`.
///
/// Entries for `local`/`meta` repositories and non-GitHub hosts are skipped without error.
/// A `rev` of 7 to 39 hex digits is a short commit hash with no resolvable version.
///
/// # Errors
///
/// Returns an error when `content` is not valid YAML or exceeds the shared nesting-depth or
/// expansion-size gate.
///
/// # Examples
///
/// ```
/// use deps_core::Dependency;
/// use deps_github_actions::parse_precommit_config;
///
/// let content = "repos:\n  - repo: https://github.com/psf/black\n    rev: 24.1.0\n";
/// let uri = deps_core::test_util::test_uri("/repo/.pre-commit-config.yaml");
/// let result = parse_precommit_config(content, &uri).unwrap();
///
/// assert_eq!(result.dependencies.len(), 1);
/// assert_eq!(result.dependencies[0].name(), "psf/black");
/// ```
pub fn parse_precommit_config(content: &str, uri: &Url) -> Result<GithubActionsParseResult> {
    deps_core::check_yaml_bounds(content, MANIFEST_LABEL)?;

    let mut receiver = PreCommitReceiver {
        stack: FrameStack::new(),
        entries: Vec::new(),
        repos_key: None,
        misshapen: Vec::new(),
    };
    Parser::new_from_str(content)
        .load(&mut receiver, false)
        .map_err(|e| DepsError::parse_error(MANIFEST_LABEL, &e))?;

    let line_table = LineOffsetTable::new(content);
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut dependencies = Vec::new();
    let mut malformed = 0_usize;
    let mut first_malformed = None;
    let mut invalid_budget =
        deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut invalid_declarations = misshapen_declarations(
        receiver.misshapen,
        content,
        &line_table,
        &mut invalid_budget,
    );
    for (index, entry) in receiver.entries.into_iter().enumerate() {
        if entry.is_local_or_meta() || budget.reject_if_exhausted() {
            continue;
        }
        match build_dependency(content, &line_table, &entry) {
            Ok(dependency) => dependencies.extend(dependency.and_then(|dep| budget.admit(dep))),
            Err(rejection) => {
                if matches!(rejection, Rejection::Malformed) {
                    malformed += 1;
                    first_malformed.get_or_insert(index);
                }
                invalid_budget.record_with(&mut invalid_declarations, || {
                    rejection_occurrence(rejection, &entry, content, &line_table)
                });
            }
        }
    }
    sort_by_position(&mut invalid_declarations);
    if let Some(first) = first_malformed {
        tracing::warn!(
            malformed,
            first_index = first,
            "skipped pre-commit `repos[]` entries whose `repo` or `rev` is missing, empty or not a string"
        );
    }

    Ok(GithubActionsParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: budget.truncation(),
        invalid_declarations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_entries_and_wrong_shapes_are_reported() {
        let missing = InvalidDeclarationReason::MissingCoordinate;
        let unsupported = InvalidDeclarationReason::UnsupportedValue;
        let uri = deps_core::test_util::test_uri("/repo/.pre-commit-config.yaml");
        for (content, expected) in [
            ("repos: black\n", vec![("repos", unsupported, 0)]),
            ("repos: {}\n", vec![("repos", unsupported, 0)]),
            (
                "repos:\n  - black\n  - hooks: []\n",
                vec![("repos", unsupported, 1), ("repos", missing, 2)],
            ),
            (
                "repos:\n  - repo: https://github.com/psf/black\n  - rev: v1\n",
                vec![
                    ("https://github.com/psf/black", missing, 1),
                    ("repos", missing, 2),
                ],
            ),
            (
                "repos:\n  - repo: \"\"\n    rev: v1\n",
                vec![("repos", missing, 1)],
            ),
            (
                "repos:\n  - repo:\n    rev: v1\n",
                vec![("repos", missing, 2)],
            ),
            (
                "repos:\n  - repo: 5\n    rev: v1\n",
                vec![("repos", missing, 1)],
            ),
            ("repos:\n", Vec::new()),
            (
                "repos:\n  - repo: local\n  - repo: meta\n  - repo: https://gitlab.com/a/b\n",
                Vec::new(),
            ),
        ] {
            let parsed = parse_precommit_config(content, &uri).expect("valid yaml");
            let found: Vec<_> = parsed
                .invalid_declarations
                .iter()
                .map(|found| (found.key.as_str(), found.reason, found.range.start.line))
                .collect();
            assert_eq!(found, expected, "{content}");
        }
    }

    #[test]
    fn unlocatable_repo_or_rev_is_reported_not_dropped() {
        let uri = deps_core::test_util::test_uri("/repo/.pre-commit-config.yaml");
        for (content, line) in [
            (
                "repos:\n  - repo: \"https://github.com/psf/bl\\x61ck\"\n    rev: 24.1.0\n    hooks: []\n",
                1,
            ),
            (
                "repos:\n  - repo: https://github.com/psf/black\n    rev: \"24.1.\\x30\"\n    hooks: []\n",
                2,
            ),
        ] {
            let parsed = parse_precommit_config(content, &uri).expect("valid yaml");

            assert!(parsed.dependencies.is_empty(), "{content}");
            assert_eq!(parsed.invalid_declarations.len(), 1, "{content}");
            let notice = &parsed.invalid_declarations[0];
            assert_eq!(notice.reason, InvalidDeclarationReason::UnsupportedValue);
            assert_eq!(notice.range.start.line, line, "{content}");
        }
    }

    #[test]
    fn unlocatable_non_github_repo_is_still_skipped_silently() {
        let uri = deps_core::test_util::test_uri("/repo/.pre-commit-config.yaml");
        let content = "repos:\n  - repo: \"https://gitlab.com/a/b\\x63\"\n    rev: 1.0.0\n";

        let parsed = parse_precommit_config(content, &uri).expect("valid yaml");

        assert!(parsed.dependencies.is_empty());
        assert!(parsed.invalid_declarations.is_empty());
    }

    #[test]
    fn local_and_meta_entries_do_not_use_the_dependency_limit() {
        let limit = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
        let mut content = String::from("repos:\n");
        for _ in 0..limit {
            content.push_str("  - repo: local\n    hooks: []\n  - repo: meta\n    hooks: []\n");
        }
        content.push_str("  - repo: https://github.com/psf/black\n    rev: 24.1.0\n");
        let uri = deps_core::test_util::test_uri("/repo/.pre-commit-config.yaml");

        let parsed = parse_precommit_config(&content, &uri).expect("valid yaml");

        assert_eq!(parsed.dependencies.len(), 1);
        assert!(parsed.dependency_truncation.is_none());
    }

    #[test]
    fn github_repo_name_ignores_scheme_and_host_case_and_accepts_www() {
        for url in [
            "https://GitHub.com/asottile/pyupgrade",
            "HTTPS://github.com/asottile/pyupgrade",
            "https://www.github.com/asottile/pyupgrade",
            "https://WWW.GitHub.COM/asottile/pyupgrade.git/",
        ] {
            assert_eq!(
                github_repo_name(url).as_deref(),
                Some("asottile/pyupgrade"),
                "{url}"
            );
        }
    }

    #[test]
    fn github_repo_name_rejects_lookalike_hosts_userinfo_ports_and_depth() {
        for url in [
            "https://github.com.evil.com/a/b",
            "https://evil.com@github.com/a/b",
            "https://github.com:443/a/b",
            "https://github.com@evil.com/a/b",
            "http://github.com/a/b",
            "https://github.com/a/b/c",
            "https://github.com",
            "https://gîthub.com/a/b",
            "",
        ] {
            assert_eq!(github_repo_name(url), None, "{url}");
        }
    }
}
