//! pip's requirements-file format as far as it says where packages come from.
//!
//! The one reading of `-r` / `-c` files and their options, shared by the routing oracle and the
//! `PyPI` parser so that both reach the same verdict. Lines, comments, the BOM and quoting are
//! read as pip reads them; a text pip would read differently is reported as
//! [`PipSource::UnknownOption`].

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

use super::PIP_OPTIONS_NAMING_NO_SOURCE;
use crate::fs_probe::{ConfigFile, lexically_normalize, read_config};
use crate::lsp_helpers::LineOffsetTable;
use crate::redact::RedactedUrl;

/// Deepest chain of `-r` and `-c` files followed.
const MAX_INCLUDE_DEPTH: usize = 8;

/// Most files followed by one [`PipIncludes`].
const MAX_FILES: usize = 256;

/// Most bytes read from the included files of one [`PipIncludes`]; the file that passes it is
/// the last one read.
const MAX_INCLUDED_BYTES: usize = 4 * 1024 * 1024;

/// Whether Python's `str.strip` and `\s` take `c` for a space: what Rust does, and U+001C to
/// U+001F.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::pip_files::is_python_space;
///
/// assert!(is_python_space('\u{1f}'));
/// assert!(!is_python_space('\u{feff}'));
/// ```
#[must_use]
pub const fn is_python_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// Whether `target`, a path as written, names a network share, which opening would contact.
///
/// Any two leading separators count, device paths included, except before the verbatim form of
/// a local drive, `\\?\C:\`, which Windows gives every canonicalized path.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::pip_files::is_network_share;
///
/// assert!(is_network_share(r"\\host\share\a.txt"));
/// assert!(is_network_share(r"\\?\UNC\host\share\a.txt"));
/// assert!(!is_network_share(r"\\?\C:\a.txt"));
/// assert!(!is_network_share("/srv/a.txt"));
/// ```
#[must_use]
pub fn is_network_share(target: &str) -> bool {
    let verbatim_drive = target.strip_prefix(r"\\?\").is_some_and(
        |rest| matches!(rest.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()),
    );
    let mut chars = target.chars();
    !verbatim_drive
        && matches!(
            (chars.next(), chars.next()),
            (Some('/' | '\\'), Some('/' | '\\'))
        )
}

/// Where one piece of a logical line starts, in the line and in the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Byte offset in [`LogicalLine::text`].
    pub logical: usize,
    /// Byte offset in the document.
    pub physical: usize,
}

/// One line as pip reads it: `\`-continued physical lines joined.
#[derive(Clone, PartialEq, Eq)]
pub struct LogicalLine {
    /// The joined text, comments included.
    pub text: String,
    /// Where each physical line's piece starts, in order.
    pub segments: Vec<Segment>,
}

/// Leaves out the text, which may hold index credentials.
impl fmt::Debug for LogicalLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogicalLine")
            .field("segments", &self.segments)
            .finish_non_exhaustive()
    }
}

/// Joins physical lines the way pip's `join_lines` does: a line ending in `\` continues on the
/// next one, unless it is a comment line, which also ends a continuation.
///
/// A leading BOM is skipped rather than stripped from `content`, which would desync every later
/// offset from the document the editor holds.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::LineOffsetTable;
/// use deps_core::operator_routing::pip_files::logical_lines;
///
/// let content = "--index-url \\\nhttps://example.org/simple\n";
/// let table = LineOffsetTable::new(content);
/// let lines: Vec<_> = logical_lines(content, &table).collect();
/// assert_eq!(lines[0].text, "--index-url https://example.org/simple");
/// ```
pub fn logical_lines<'a>(
    content: &'a str,
    line_table: &'a LineOffsetTable,
) -> impl Iterator<Item = LogicalLine> + 'a {
    let mut lines = content.lines().enumerate();
    std::iter::from_fn(move || {
        let mut logical = LogicalLine {
            text: String::new(),
            segments: Vec::new(),
        };
        for (line_idx, raw_line) in lines.by_ref() {
            let Some(mut physical) = line_table.line_start(line_idx) else {
                continue;
            };
            let mut line = raw_line;
            if line_idx == 0
                && let Some(stripped) = line.strip_prefix('\u{feff}')
            {
                physical += line.len() - stripped.len();
                line = stripped;
            }
            let is_comment = line.trim_start_matches(is_python_space).starts_with('#');
            // Keeps the comment whitespace-preceded once appended to a continuation.
            if is_comment && !logical.segments.is_empty() {
                logical.text.push(' ');
            }
            let continued = line.strip_suffix('\\').filter(|_| !is_comment);
            logical.segments.push(Segment {
                logical: logical.text.len(),
                physical,
            });
            logical
                .text
                .push_str(continued.map_or(line, |l| l.trim_end_matches('\\')));
            if continued.is_none() {
                return Some(logical);
            }
        }
        (!logical.segments.is_empty()).then_some(logical)
    })
}

/// Cuts `line` at the first `#` that starts it or follows a space, matching pip's
/// `COMMENT_RE = r'(^|\s+)#.*$'`.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::pip_files::strip_comment;
///
/// assert_eq!(strip_comment("requests # pinned"), "requests ");
/// assert_eq!(strip_comment("pkg @ https://example.org/a#egg=b"), "pkg @ https://example.org/a#egg=b");
/// ```
#[must_use]
pub fn strip_comment(line: &str) -> &str {
    let mut after_space = true;
    for (i, c) in line.char_indices() {
        if c == '#' && after_space {
            return line.get(..i).unwrap_or(line);
        }
        after_space = is_python_space(c);
    }
    line
}

/// Something a requirements file says about where packages come from.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::pip_files::{PipIncludes, PipSource};
///
/// let index = PipIncludes::default().walk(None, "-i https://r.example/simple", &mut |source| {
///     match source {
///         PipSource::Index(url) => Some(url.to_owned()),
///         _ => None,
///     }
/// });
/// assert_eq!(index.as_deref(), Some("https://r.example/simple"));
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PipSource<'a> {
    /// The value of `-i` or `--index-url`: an index in place of the default one.
    Index(&'a str),
    /// The value of `--extra-index-url`: an index beside the default one.
    ExtraIndex(&'a str),
    /// `-f` or `--find-links`: packages taken from a page or directory beside the index.
    FindLinks,
    /// `--no-index`: no index at all.
    NoIndex,
    /// Text that may name a source in a way this does not read.
    UnknownOption,
    /// A `-r` or `-c` file that was not read: remote, on a network share, variable-named,
    /// unreadable or over a bound. Holds the target as written, which may carry credentials.
    UnreadInclude(&'a str),
}

/// Shows an index URL redacted.
impl fmt::Debug for PipSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index(url) => f
                .debug_tuple("Index")
                .field(&RedactedUrl::new(url))
                .finish(),
            Self::ExtraIndex(url) => f
                .debug_tuple("ExtraIndex")
                .field(&RedactedUrl::new(url))
                .finish(),
            Self::FindLinks => f.write_str("FindLinks"),
            Self::NoIndex => f.write_str("NoIndex"),
            Self::UnknownOption => f.write_str("UnknownOption"),
            Self::UnreadInclude(target) => f
                .debug_tuple("UnreadInclude")
                .field(&RedactedUrl::new(target))
                .finish(),
        }
    }
}

/// Where a [`PipSource`] is written, relative to the file walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipOrigin<'a> {
    /// In the walked text itself.
    Walked,
    /// In the file at this path, which it includes.
    Included(&'a Path),
}

impl<'a> PipOrigin<'a> {
    /// The origin of the text of `path`, `depth` includes away from the walked one.
    fn at(path: Option<&'a Path>, depth: usize) -> Self {
        path.filter(|_| depth > 0)
            .map_or(Self::Walked, Self::Included)
    }
}

/// Follows the `-r` and `-c` files of requirements files, reading each file at most once.
#[derive(Debug, Default)]
pub struct PipIncludes {
    seen: HashSet<PathBuf>,
    included: Vec<PathBuf>,
    included_bytes: usize,
}

impl PipIncludes {
    /// Walks `content`, read from `path`, and every file it includes, until `judge` answers
    /// `Some`. Without a `path` a relative include cannot be read.
    ///
    /// A missing included file reports nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::pip_files::{PipIncludes, PipSource};
    ///
    /// let mut includes = PipIncludes::default();
    /// let found = includes.walk(None, "-r ${BASE}/a.txt", &mut |source| {
    ///     Some(source == PipSource::UnreadInclude("${BASE}/a.txt"))
    /// });
    /// assert_eq!(found, Some(true));
    /// ```
    pub fn walk<T>(
        &mut self,
        path: Option<&Path>,
        content: &str,
        judge: &mut impl FnMut(PipSource<'_>) -> Option<T>,
    ) -> Option<T> {
        self.walk_with_origin(path, content, &mut |_, source| judge(source))
    }

    /// [`Self::walk`] that also says whether each source is written in `content` itself or in a
    /// file it includes. A `-r` or `-c` line of `content` that cannot be followed is reported
    /// with [`PipOrigin::Walked`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::pip_files::{PipIncludes, PipOrigin, PipSource};
    ///
    /// let found = PipIncludes::default().walk_with_origin(None, "--no-index", &mut |origin, source| {
    ///     Some((origin == PipOrigin::Walked, source == PipSource::NoIndex))
    /// });
    /// assert_eq!(found, Some((true, true)));
    /// ```
    pub fn walk_with_origin<T>(
        &mut self,
        path: Option<&Path>,
        content: &str,
        judge: &mut impl FnMut(PipOrigin<'_>, PipSource<'_>) -> Option<T>,
    ) -> Option<T> {
        if let Some(path) = path {
            self.seen.insert(path.to_path_buf());
        }
        self.text(path, content, 0, judge)
    }

    /// Whether the file at `path` was walked or included already.
    #[must_use]
    pub fn has_walked(&self, path: &Path) -> bool {
        self.seen.contains(path)
    }

    /// The files followed through `-r` and `-c`, missing ones included.
    #[must_use]
    pub fn included(&self) -> &[PathBuf] {
        &self.included
    }

    fn text<T>(
        &mut self,
        path: Option<&Path>,
        content: &str,
        depth: usize,
        judge: &mut impl FnMut(PipOrigin<'_>, PipSource<'_>) -> Option<T>,
    ) -> Option<T> {
        let origin = PipOrigin::at(path, depth);
        if has_other_line_break(content)
            && let Some(found) = judge(origin, PipSource::UnknownOption)
        {
            return Some(found);
        }
        let line_table = LineOffsetTable::new(content);
        logical_lines(content, &line_table).find_map(|logical| {
            let line = strip_comment(&logical.text).trim_matches(is_python_space);
            self.line(path, line, depth, judge)
        })
    }

    fn line<T>(
        &mut self,
        path: Option<&Path>,
        line: &str,
        depth: usize,
        judge: &mut impl FnMut(PipOrigin<'_>, PipSource<'_>) -> Option<T>,
    ) -> Option<T> {
        let origin = PipOrigin::at(path, depth);
        // pip expands `${VAR}` before it looks for options, and takes a line starting with a
        // quote or `\` for a requirement, which it then rejects.
        if line.starts_with("${") || line.starts_with(['\\', '"', '\'']) {
            return judge(origin, PipSource::UnknownOption);
        }
        if !line.starts_with('-') {
            return None;
        }
        let Some(words) = shell_words(line) else {
            return judge(origin, PipSource::UnknownOption);
        };
        let mut words = words.iter().map(String::as_str);
        while let Some(word) = words.next() {
            let (option, inline) = split_option(word);
            let mut value = || inline.or_else(|| words.next()).unwrap_or_default();
            let found = match option {
                "-i" | "--index-url" => judge(origin, PipSource::Index(value())),
                "--extra-index-url" => judge(origin, PipSource::ExtraIndex(value())),
                "-f" | "--find-links" => judge(origin, PipSource::FindLinks),
                "--no-index" => judge(origin, PipSource::NoIndex),
                "-r" | "--requirement" | "-c" | "--constraint" => {
                    self.include(path, value(), depth, judge)
                }
                // pip also takes abbreviations such as `--index`, so an unknown option is not
                // assumed to be harmless.
                other
                    if (other.starts_with('-')
                        && !PIP_OPTIONS_NAMING_NO_SOURCE.contains(&other))
                        || other.starts_with("${") =>
                {
                    judge(origin, PipSource::UnknownOption)
                }
                _ => None,
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }

    fn include<T>(
        &mut self,
        from: Option<&Path>,
        target: &str,
        depth: usize,
        judge: &mut impl FnMut(PipOrigin<'_>, PipSource<'_>) -> Option<T>,
    ) -> Option<T> {
        let origin = PipOrigin::at(from, depth);
        if is_url(target)
            || is_network_share(target)
            || target.contains('$')
            || depth >= MAX_INCLUDE_DEPTH
        {
            return judge(origin, PipSource::UnreadInclude(target));
        }
        let joined = from
            .and_then(Path::parent)
            .map_or_else(|| PathBuf::from(target), |dir| dir.join(target));
        let Some(path) = lexically_normalize(&joined) else {
            return judge(origin, PipSource::UnreadInclude(target));
        };
        if !self.seen.insert(path.clone()) {
            return None;
        }
        self.included.push(path.clone());
        if self.seen.len() > MAX_FILES || self.included_bytes > MAX_INCLUDED_BYTES {
            return judge(origin, PipSource::UnreadInclude(target));
        }
        match read_config(&path) {
            ConfigFile::Missing => None,
            ConfigFile::Unreadable => judge(origin, PipSource::UnreadInclude(target)),
            ConfigFile::Text(content) => {
                self.included_bytes += content.len();
                if self.included_bytes > MAX_INCLUDED_BYTES {
                    return judge(origin, PipSource::UnreadInclude(target));
                }
                self.text(Some(&path), &content, depth + 1, judge)
            }
        }
    }
}

/// Whether pip would fetch `target` rather than open it.
pub(super) fn is_url(target: &str) -> bool {
    target.contains("://")
        || target.split_once(':').is_some_and(|(scheme, _)| {
            ["http", "https", "file"]
                .iter()
                .any(|known| scheme.eq_ignore_ascii_case(known))
        })
}

/// Whether pip would end a line somewhere other than at `\n` or `\r\n`.
fn has_other_line_break(content: &str) -> bool {
    content.split("\r\n").any(|part| {
        part.contains([
            '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}',
        ])
    })
}

/// Splits `line` as Python's `shlex.split` does, `None` for an unbalanced quote or a trailing
/// `\`.
fn shell_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => words.extend(word.take()),
            '\\' => word.get_or_insert_default().push(chars.next()?),
            '\'' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '\'' => break,
                        quoted => word.push(quoted),
                    }
                }
            }
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => {
                            let escaped = chars.next()?;
                            if !matches!(escaped, '"' | '\\') {
                                word.push('\\');
                            }
                            word.push(escaped);
                        }
                        quoted => word.push(quoted),
                    }
                }
            }
            other => word.get_or_insert_default().push(other),
        }
    }
    words.extend(word);
    Some(words)
}

/// An option and the value written against it, as in `--index-url=x` or `-ix`.
fn split_option(word: &str) -> (&str, Option<&str>) {
    if word.starts_with("--") {
        return word
            .split_once('=')
            .map_or((word, None), |(option, value)| (option, Some(value)));
    }
    match word.split_at_checked(2) {
        Some((option, value)) if option.starts_with('-') && !value.is_empty() => {
            (option, Some(value))
        }
        _ => (word, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(path: Option<&Path>, content: &str) -> Vec<String> {
        let mut found = Vec::new();
        let stopped: Option<()> = PipIncludes::default().walk(path, content, &mut |source| {
            found.push(match source {
                PipSource::UnreadInclude(_) => "UnreadInclude".to_string(),
                other => format!("{other:?}"),
            });
            None
        });
        assert_eq!(stopped, None);
        found
    }

    #[test]
    fn options_are_read_as_pip_reads_them() {
        for content in [
            "--no-index",
            "\u{feff}--no-index",
            "--no\\\n-index",
            "# comment \\\n--no-index",
            "--pre --no-index # trailing",
            "--trusted-host x \"--no-index\"",
        ] {
            assert_eq!(sources(None, content), ["NoIndex"], "{content:?}");
        }
        assert_eq!(sources(None, "-f ./wheels"), ["FindLinks"]);
        assert_eq!(
            sources(None, "--extra-index-url https://r.example/simple"),
            [r#"ExtraIndex("https://r.example/simple")"#]
        );
        for content in [
            "--trusted-host x \"--index-url=https://r.example/simple\"",
            "--index-url 'https://r.example/simple'",
            "--index-url https://r.example/\\simple",
            "-ihttps://r.example/simple",
        ] {
            assert_eq!(
                sources(None, content),
                [r#"Index("https://r.example/simple")"#],
                "{content:?}"
            );
        }
    }

    #[test]
    fn text_pip_would_read_differently_is_unknown() {
        for content in [
            "--index-url \"https://r.example/simple",
            "--pre \\ # c",
            "x\r--pre",
            "x\u{c}--pre",
            "x\u{2028}--pre",
            "${OPTIONS}",
            "--pre ${OPTIONS}",
            "\\--pre",
            "'--no-index'",
            "\"--index-url\" https://r.example/simple",
            "--index https://r.example/simple",
        ] {
            assert_eq!(sources(None, content), ["UnknownOption"], "{content:?}");
        }
        for content in ["requests\r\nflask\r\n", "requests --hash=sha256:x", "--pre"] {
            assert_eq!(sources(None, content), [""; 0], "{content:?}");
        }
    }

    #[test]
    fn included_files_are_followed_with_quoted_and_escaped_names() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "\u{feff}--no-index\n-r a.txt").unwrap();
        std::fs::write(dir.path().join("a b.txt"), "--no-index").unwrap();
        let root = dir.path().join("requirements.txt");

        for content in [
            "-r a.txt",
            "-r \"a.txt\"",
            "-r 'a.txt'",
            "-ra.txt",
            "--constraint=a.txt",
            "-r a\\ b.txt",
            "-r missing.txt\n-r a.txt",
        ] {
            assert_eq!(sources(Some(&root), content), ["NoIndex"], "{content:?}");
        }
        assert_eq!(sources(Some(&root), "-r missing.txt"), [""; 0]);
        for content in [
            "-r https://r.example/x",
            "-r file:a.txt",
            "-r ${DIR}/a.txt",
            "-r .",
        ] {
            assert_eq!(
                sources(Some(&root), content),
                ["UnreadInclude"],
                "{content:?}"
            );
        }
        assert_eq!(sources(None, "-r a.txt"), ["UnreadInclude"]);
        let absolute = format!("-r '{}'", dir.path().join("a.txt").display());
        assert_eq!(sources(None, &absolute), ["NoIndex"]);
    }

    #[test]
    fn debug_hides_credentials() {
        let url = "https://user:hunter2@r.example/simple?token=hunter2";
        let content = format!("--index-url {url}");
        let table = LineOffsetTable::new(&content);
        let line = logical_lines(&content, &table).next().unwrap();

        for rendered in [format!("{line:?}"), format!("{:?}", PipSource::Index(url))] {
            assert!(!rendered.contains("hunter2"), "{rendered}");
        }
    }

    #[test]
    fn files_over_the_count_bound_are_unread() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("requirements.txt");
        let includes = |count: usize| {
            let lines: Vec<String> = (0..count).map(|index| format!("-r {index}.txt")).collect();
            lines.join("\n")
        };

        // The walked file counts towards the bound.
        assert_eq!(sources(Some(&root), &includes(MAX_FILES - 1)), [""; 0]);
        assert_eq!(
            sources(Some(&root), &includes(MAX_FILES)),
            ["UnreadInclude"]
        );
    }

    #[test]
    fn spaces_are_those_python_strips() {
        for content in [
            "\u{1f}--no-index",
            "\u{1f}# comment \\\n--no-index",
            "\u{a0}--no-index\u{1f}# comment",
        ] {
            assert_eq!(sources(None, content), ["NoIndex"], "{content:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "--no-index").unwrap();
        let root = dir.path().join("requirements.txt");
        assert_eq!(sources(Some(&root), "-r a.txt\u{1f}# comment"), ["NoIndex"]);
    }

    #[test]
    fn a_network_share_is_not_opened() {
        for content in [
            "-r //host/share/a.txt",
            "-r \"//host/share/a.txt\"",
            "-r '\\\\host\\share\\a.txt'",
            "-c /\\\\host/a.txt",
        ] {
            let mut includes = PipIncludes::default();
            let found = includes.walk(None, content, &mut |source| {
                Some(matches!(source, PipSource::UnreadInclude(_)))
            });
            assert_eq!(found, Some(true), "{content:?}");
            assert!(includes.included().is_empty(), "{content:?}");
        }
    }

    #[test]
    fn only_a_verbatim_local_drive_is_no_network_share_among_double_separators() {
        for local in [r"\\?\C:\a.txt", r"\\?\z:\"] {
            assert!(!is_network_share(local), "{local}");
        }
        for share in [
            r"\\host\share\a.txt",
            "//host/share/a.txt",
            r"/\host\a.txt",
            r"\\?\UNC\host\share\a.txt",
            r"\\?\GLOBALROOT\Device\Mup\host\share",
            r"\\?\Volume{1}\a.txt",
            r"\\.\C:\a.txt",
            r"\\.\pipe\x",
            "//?/C:/a.txt",
            r"\\?\C:",
            r"\\?\C:a.txt",
            r"\\?\1:\a.txt",
        ] {
            assert!(is_network_share(share), "{share}");
        }
    }

    #[test]
    fn included_files_share_one_byte_budget() {
        let dir = tempfile::tempdir().unwrap();
        let half = "#".repeat(MAX_INCLUDED_BYTES / 2);
        std::fs::write(dir.path().join("a.txt"), &half).unwrap();
        std::fs::write(dir.path().join("b.txt"), &half).unwrap();
        std::fs::write(dir.path().join("c.txt"), "--no-index").unwrap();
        let root = dir.path().join("requirements.txt");

        assert_eq!(sources(Some(&root), "-r a.txt\n-r c.txt"), ["NoIndex"]);
        assert_eq!(
            sources(Some(&root), "-r a.txt\n-r b.txt\n-r c.txt"),
            ["UnreadInclude"]
        );
    }

    #[test]
    fn a_chain_over_the_depth_bound_is_unread_and_every_file_is_listed() {
        let dir = tempfile::tempdir().unwrap();
        for level in 0..=MAX_INCLUDE_DEPTH {
            let next = format!("-r {}.txt", level + 1);
            std::fs::write(dir.path().join(format!("{level}.txt")), next).unwrap();
        }
        let root = dir.path().join("requirements.txt");
        let mut includes = PipIncludes::default();

        let found = includes.walk(Some(&root), "-r 0.txt", &mut |source| {
            Some(matches!(source, PipSource::UnreadInclude(_)))
        });

        assert_eq!(found, Some(true));
        assert_eq!(includes.included().len(), MAX_INCLUDE_DEPTH);
        assert!(includes.has_walked(&root));
    }
}
