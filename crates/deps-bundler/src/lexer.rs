//! Splits a `Gemfile` into the Ruby statements the line-based [`crate::parser`] reads.
//!
//! Drops text that is not code (heredoc bodies, `=begin`/`=end` comments), separates statements
//! that share a physical line, and rewrites `%q`/`%Q` literals as ordinary quoted strings.

use std::collections::HashMap;
use std::ops::Range;

use deps_core::quote_scan::{ScanSyntax, read_string_literal};

/// Method names whose one-line `... do stmt end` form is split into separate statements.
const BLOCK_DSL_METHODS: [&str; 9] = [
    "env",
    "git",
    "git_source",
    "group",
    "install_if",
    "path",
    "platform",
    "platforms",
    "source",
];

/// A `Gemfile` prepared for line-based parsing.
pub(crate) struct Lexed {
    /// The source with `%q`/`%Q` delimiters rewritten; byte offsets match the original.
    pub(crate) text: String,
    /// Byte spans of the code statements, in source order.
    pub(crate) statements: Vec<Range<usize>>,
}

/// Which lines may close a heredoc.
#[derive(Clone, Copy)]
enum Indent {
    /// `<<ID`: the terminator starts at column 0.
    Flush,
    /// `<<-ID` / `<<~ID`: the terminator may be indented.
    Any,
}

struct Heredoc<'a> {
    terminator: &'a str,
    indent: Indent,
}

/// Line numbers by text, so each terminator lookup is a binary search.
struct LineIndex<'a> {
    flush: HashMap<&'a str, Vec<usize>>,
    trimmed: HashMap<&'a str, Vec<usize>>,
}

impl<'a> LineIndex<'a> {
    fn new(content: &'a str) -> Self {
        let mut flush: HashMap<_, Vec<usize>> = HashMap::new();
        let mut trimmed: HashMap<_, Vec<usize>> = HashMap::new();
        for (number, line) in content.lines().enumerate() {
            flush.entry(line).or_default().push(number);
            trimmed.entry(line.trim()).or_default().push(number);
        }
        Self { flush, trimmed }
    }

    fn terminator_at_or_after(&self, heredoc: &Heredoc<'_>, from: usize) -> Option<usize> {
        let map = match heredoc.indent {
            Indent::Flush => &self.flush,
            Indent::Any => &self.trimmed,
        };
        let numbers = map.get(heredoc.terminator)?;
        numbers
            .get(numbers.partition_point(|&number| number < from))
            .copied()
    }
}

/// Scans `content` once, line by line.
pub(crate) fn lex(content: &str) -> Lexed {
    let mut text = content.as_bytes().to_vec();
    let mut statements = Vec::new();
    let mut index = None;
    let mut depth = 0usize;
    let mut in_block_comment = false;
    let mut skip_before = 0usize;
    let mut offset = 0usize;

    for (number, raw) in content.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        if number < skip_before {
            continue;
        }
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);

        if in_block_comment {
            in_block_comment = !is_comment_marker(line, "=end");
            continue;
        }
        if is_comment_marker(line, "=begin") {
            in_block_comment = true;
            continue;
        }

        let scanned = scan_line(line, &mut depth);
        for (at, byte) in scanned.rewrites {
            if let Some(slot) = text.get_mut(start + at) {
                *slot = byte;
            }
        }
        statements.extend(
            split_at(line, &scanned.cuts)
                .into_iter()
                .map(|span| start + span.start..start + span.end),
        );

        // An opener with no terminator is left alone, so a misread `<<` cannot hide the file.
        let mut next = number + 1;
        for heredoc in &scanned.heredocs {
            let index = index.get_or_insert_with(|| LineIndex::new(content));
            if let Some(end) = index.terminator_at_or_after(heredoc, next) {
                next = end + 1;
            }
        }
        skip_before = next;
    }

    // Only ASCII bytes replace ASCII bytes, so the buffer stays valid UTF-8.
    let text = String::from_utf8(text).unwrap_or_else(|_| content.to_owned());
    Lexed { text, statements }
}

/// `=begin` / `=end` count only at column 0, followed by whitespace or nothing.
fn is_comment_marker(line: &str, marker: &str) -> bool {
    line.strip_prefix(marker)
        .is_some_and(|rest| rest.chars().next().is_none_or(char::is_whitespace))
}

/// The pieces of `line` between `cuts`; a line without cuts is kept whole, even when blank.
fn split_at(line: &str, cuts: &[Range<usize>]) -> Vec<Range<usize>> {
    if cuts.is_empty() {
        return std::iter::once(0..line.len()).collect();
    }
    let starts = std::iter::once(0).chain(cuts.iter().map(|cut| cut.end));
    let ends = cuts
        .iter()
        .map(|cut| cut.start)
        .chain(std::iter::once(line.len()));
    starts
        .zip(ends)
        .map(|(start, end)| start..end)
        .filter(|span| {
            line.get(span.clone())
                .is_some_and(|piece| !piece.trim().is_empty())
        })
        .collect()
}

#[derive(Default)]
struct ScannedLine<'a> {
    /// Separators between statements: `;`, or an empty range next to `do` / `end`.
    cuts: Vec<Range<usize>>,
    heredocs: Vec<Heredoc<'a>>,
    rewrites: Vec<(usize, u8)>,
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii()
}

fn word_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .position(|&byte| !is_word_byte(byte))
        .unwrap_or(bytes.len())
}

fn first_word(line: &str) -> &str {
    let line = line.trim_start();
    line.get(..word_len(line.as_bytes())).unwrap_or_default()
}

/// `depth` is the bracket nesting carried across lines, so a `;` inside a multi-line
/// `-> { a; b }` does not cut a `gem` call off from its later `source:` option.
fn scan_line<'a>(line: &'a str, depth: &mut usize) -> ScannedLine<'a> {
    let bytes = line.as_bytes();
    let mut scanned = ScannedLine::default();
    // A new `gem` or `end` line resynchronizes after an unbalanced bracket.
    if matches!(first_word(line), "gem" | "end") {
        *depth = 0;
    }
    let mut statement_start = 0;
    let mut inline_block = false;
    let mut at = 0;

    while let Some(&byte) = bytes.get(at) {
        let previous = at.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        match byte {
            b'#' => break,
            b'\'' | b'"' => {
                let Some(literal) = read_string_literal(line, at, ScanSyntax::Ruby) else {
                    break;
                };
                at = literal.end;
                continue;
            }
            b'%' => {
                if let Some(end) = rewrite_percent_literal(bytes, at, &mut scanned.rewrites) {
                    at = end;
                    continue;
                }
            }
            b'<' => {
                if let Some((heredoc, end)) = heredoc_opener(line, at) {
                    scanned.heredocs.push(heredoc);
                    at = end;
                    continue;
                }
            }
            b'(' | b'[' | b'{' => *depth += 1,
            b')' | b']' | b'}' => *depth = depth.saturating_sub(1),
            b';' if *depth == 0 => {
                scanned.cuts.push(at..at + 1);
                statement_start = at + 1;
            }
            _ if is_word_byte(byte) => {
                let end = at + word_len(bytes.get(at..).unwrap_or_default());
                let is_keyword = *depth == 0
                    && !matches!(previous, Some(b'.' | b':' | b'@' | b'$'))
                    && bytes.get(end) != Some(&b':');
                match line.get(at..end) {
                    Some("do") if is_keyword => {
                        let statement = line.get(statement_start..at).unwrap_or_default();
                        if BLOCK_DSL_METHODS.contains(&first_word(statement))
                            && let Some(body) = inline_body_start(line, end)
                        {
                            scanned.cuts.push(body..body);
                            statement_start = body;
                            inline_block = true;
                            at = body;
                            continue;
                        }
                    }
                    Some("end") if is_keyword && inline_block => {
                        scanned.cuts.push(at..at);
                        statement_start = at;
                    }
                    _ => {}
                }
                at = end;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    scanned
}

/// Where the body of a `do` block starts when it shares the line with its `do`.
fn inline_body_start(line: &str, after_do: usize) -> Option<usize> {
    let rest = line.get(after_do..)?;
    let mut body = rest.trim_start();
    if let Some(params) = body.strip_prefix('|') {
        body = params.split_once('|')?.1.trim_start();
    }
    (!body.is_empty() && !body.starts_with('#')).then(|| line.len() - body.len())
}

/// Turns `%q(x)` at `at` into `  'x'`, returning the offset past the literal.
fn rewrite_percent_literal(
    bytes: &[u8],
    at: usize,
    rewrites: &mut Vec<(usize, u8)>,
) -> Option<usize> {
    let interpolates = match bytes.get(at + 1)? {
        b'q' => false,
        b'Q' => true,
        _ => return None,
    };
    let open = *bytes.get(at + 2)?;
    if !open.is_ascii_punctuation() {
        return None;
    }
    let close = match open {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        b'<' => b'>',
        other => other,
    };
    let content_start = at + 3;
    let mut nesting = 0usize;
    let mut end = content_start;
    loop {
        // Unterminated: skip the line, so repeated openers are not each rescanned to its end.
        let Some(&byte) = bytes.get(end) else {
            return Some(bytes.len());
        };
        if byte == b'\\' {
            end += 2;
            continue;
        }
        if byte == close {
            if nesting == 0 {
                break;
            }
            nesting -= 1;
        } else if byte == open {
            nesting += 1;
        }
        end += 1;
    }
    let content = bytes.get(content_start..end)?;
    let preferred = if interpolates { *b"\"'" } else { *b"'\"" };
    // Content holding both quote kinds stays as written and is reported as unreadable.
    if let Some(quote) = preferred.into_iter().find(|q| !content.contains(q)) {
        rewrites.extend([(at, b' '), (at + 1, b' '), (at + 2, quote), (end, quote)]);
    }
    Some(end + 1)
}

/// A heredoc opener at `at` (`<<ID`, `<<-ID`, `<<~'ID'`) and the offset past it.
fn heredoc_opener(line: &str, at: usize) -> Option<(Heredoc<'_>, usize)> {
    let bytes = line.as_bytes();
    if bytes.get(at + 1) != Some(&b'<') {
        return None;
    }
    let mut start = at + 2;
    let indent = if matches!(bytes.get(start), Some(b'-' | b'~')) {
        start += 1;
        Indent::Any
    } else {
        Indent::Flush
    };
    let (terminator, end) = if let Some(&quote @ (b'\'' | b'"' | b'`')) = bytes.get(start) {
        let (name, _) = line.get(start + 1..)?.split_once(char::from(quote))?;
        (name, start + name.len() + 2)
    } else {
        // `a<<b` and `class <<self` are not heredocs.
        let before = line.get(..at)?;
        let glued = before
            .bytes()
            .next_back()
            .is_some_and(|b| is_word_byte(b) || matches!(b, b')' | b']' | b'}'));
        if matches!(indent, Indent::Flush) && (glued || before.trim_end().ends_with("class")) {
            return None;
        }
        if bytes.get(start).is_none_or(u8::is_ascii_digit) {
            return None;
        }
        let end = start + word_len(bytes.get(start..)?);
        (line.get(start..end)?, end)
    };
    (!terminator.is_empty()).then_some((Heredoc { terminator, indent }, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statements(content: &str) -> Vec<String> {
        let lexed = lex(content);
        lexed
            .statements
            .iter()
            .map(|span| lexed.text.get(span.clone()).unwrap().trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }

    #[test]
    fn splits_semicolons_only_outside_strings_comments_and_brackets() {
        assert_eq!(
            statements("gem 'a'; gem 'b' # c; d\ngem 'e;f', x: -> { g; h }"),
            ["gem 'a'", "gem 'b' # c; d", "gem 'e;f', x: -> { g; h }"]
        );
    }

    #[test]
    fn splits_a_one_line_block() {
        assert_eq!(
            statements("platforms :ruby do gem 'a' end"),
            ["platforms :ruby do", "gem 'a'", "end"]
        );
        assert_eq!(
            statements("gem 'a', install_if: -> do true end"),
            ["gem 'a', install_if: -> do true end"]
        );
    }

    #[test]
    fn drops_heredoc_bodies_and_block_comments() {
        for opener in ["<<~T", "<<-T", "<<T", "<<~'T'"] {
            assert_eq!(
                statements(&format!("x = {opener}\ngem 'fake'\nT\ngem 'a'")),
                [format!("x = {opener}"), "gem 'a'".to_owned()]
            );
        }
        assert_eq!(
            statements("f(<<A, <<B)\ngem 'f1'\nA\ngem 'f2'\nB\ngem 'a'"),
            ["f(<<A, <<B)", "gem 'a'"]
        );
        assert_eq!(
            statements("=begin x\ngem 'fake'\n=end\ngem 'a'"),
            ["gem 'a'"]
        );
        assert_eq!(statements("=begin\ngem 'fake'"), Vec::<String>::new());
    }

    #[test]
    fn a_shift_or_unterminated_heredoc_hides_nothing() {
        for first in ["list << item", "a<<b", "class <<self", "x = <<~NEVER"] {
            assert_eq!(
                statements(&format!("{first}\ngem 'a'\nb\nself")),
                [first, "gem 'a'", "b", "self"]
            );
        }
    }

    #[test]
    fn many_unterminated_percent_literals_stay_linear() {
        let line = "%q(".repeat(200_000);
        assert_eq!(lex(&line).text, line);
    }

    #[test]
    fn rewrites_percent_literals_in_place() {
        let source = "gem %q(rack), %Q{2.0.0} # %q(no)\ngem '%q(x)', %q<a(b)>";
        let lexed = lex(source);
        assert_eq!(lexed.text.len(), source.len());
        assert_eq!(
            lexed.text,
            "gem   'rack',   \"2.0.0\" # %q(no)\ngem '%q(x)',   'a(b)'"
        );
    }
}
