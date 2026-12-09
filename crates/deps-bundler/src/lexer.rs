//! Splits a `Gemfile` into the Ruby statements the line-based [`crate::parser`] reads.
//!
//! Drops text that is not code (heredoc bodies, multi-line strings, `=begin`/`=end` comments,
//! everything from `__END__`), separates statements that share a physical line or a `{ }`
//! block, and rewrites `%q`/`%Q` literals as ordinary quoted strings.

use std::collections::HashMap;
use std::ops::Range;

use deps_core::quote_scan::{ScanSyntax, read_string_literal};

/// A `Gemfile` prepared for line-based parsing.
pub(crate) struct Lexed {
    /// The source with `%q`/`%Q` delimiters rewritten; byte offsets match the original.
    pub(crate) text: String,
    /// The code statements, in source order.
    pub(crate) statements: Vec<Statement>,
}

/// One statement of a lexed `Gemfile`.
pub(crate) struct Statement {
    /// Byte span in the source.
    pub(crate) span: Range<usize>,
    pub(crate) kind: StatementKind,
}

/// What a statement is to block nesting, beyond what its own text says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatementKind {
    /// Ordinary code, `do` openers and `end` included.
    Code,
    /// The call in front of a `{` block.
    BraceOpen,
    /// The `}` closing such a block.
    BraceClose,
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
    let mut nesting = Nesting::default();
    let mut strings = MultilineStrings::default();
    let mut in_block_comment = false;
    let mut skip_before = 0usize;
    let mut offset = 0usize;

    for (number, raw) in content.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        if number < skip_before || offset <= strings.resume {
            continue;
        }
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let from = strings.resume.saturating_sub(start).min(line.len());

        if from == 0 {
            if in_block_comment {
                in_block_comment = !is_comment_marker(line, "=end");
                continue;
            }
            if is_comment_marker(line, "=begin") {
                in_block_comment = true;
                continue;
            }
            // Ruby stops reading here; the rest is the `DATA` section.
            if line == "__END__" {
                break;
            }
        }

        let scanned = scan_line(line, from, &mut nesting);
        for &(at, byte) in &scanned.rewrites {
            if let Some(slot) = text.get_mut(start + at) {
                *slot = byte;
            }
        }
        statements.extend(
            split_at(line, from, &scanned.cuts)
                .into_iter()
                .map(|span| Statement {
                    kind: scanned.kind_of(&span),
                    span: start + span.start..start + span.end,
                }),
        );
        if let Some(at) = scanned.open_quote {
            strings.open(content, start + at);
        }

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

/// String literals that span lines.
#[derive(Default)]
struct MultilineStrings {
    /// Byte offset where code resumes after the latest one.
    resume: usize,
    /// Quote characters known to have no closer in the rest of the file.
    unclosed: Vec<u8>,
    /// Bytes spent looking for closers.
    scanned: usize,
}

/// Closer searches may read this many times the file's size, then stop skipping strings, so
/// quotes that each scan far ahead cannot make lexing quadratic.
const SCAN_BUDGET_FACTOR: usize = 4;

impl MultilineStrings {
    /// Skips the literal opening at `at`, if it closes somewhere plausible: a quote followed by
    /// a word is more likely the opener of a later string, so a misread or half-typed quote
    /// cannot hide the file.
    fn open(&mut self, content: &str, at: usize) {
        let Some(&quote) = content.as_bytes().get(at) else {
            return;
        };
        if self.unclosed.contains(&quote)
            || self.scanned > content.len().saturating_mul(SCAN_BUDGET_FACTOR)
        {
            return;
        }
        let Some(rest) = content.get(at..) else {
            return;
        };
        let Some(literal) = read_string_literal(rest, 0, ScanSyntax::Ruby) else {
            self.scanned += rest.len();
            self.unclosed.push(quote);
            return;
        };
        // With interpolation the search may have run to the end before settling on a closer.
        let interpolated = rest
            .get(literal.content.clone())
            .is_some_and(|body| body.contains("#{"));
        self.scanned += if interpolated {
            rest.len()
        } else {
            literal.end
        };
        let plausible = rest
            .get(literal.end..)
            .and_then(|after| after.chars().next())
            .is_none_or(|c| c.is_whitespace() || "),.;]}#+".contains(c));
        if plausible {
            self.resume = at + literal.end;
        }
    }
}

/// `=begin` / `=end` count only at column 0, followed by whitespace or nothing.
fn is_comment_marker(line: &str, marker: &str) -> bool {
    line.strip_prefix(marker)
        .is_some_and(|rest| rest.chars().next().is_none_or(char::is_whitespace))
}

/// The pieces of `line[from..]` between `cuts`; a line without cuts is kept whole, even when
/// blank.
fn split_at(line: &str, from: usize, cuts: &[Range<usize>]) -> Vec<Range<usize>> {
    if cuts.is_empty() {
        return std::iter::once(from..line.len()).collect();
    }
    let starts = std::iter::once(from).chain(cuts.iter().map(|cut| cut.end));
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
    /// Separators between statements: `;`, a block's `{`, or an empty range next to `do` /
    /// `end` / `}`.
    cuts: Vec<Range<usize>>,
    heredocs: Vec<Heredoc<'a>>,
    rewrites: Vec<(usize, u8)>,
    /// Offsets of the `{` and `}` that open and close a DSL block.
    brace_opens: Vec<usize>,
    brace_closes: Vec<usize>,
    /// Offset of a quote that does not close on this line.
    open_quote: Option<usize>,
}

impl ScannedLine<'_> {
    fn kind_of(&self, span: &Range<usize>) -> StatementKind {
        if self.brace_opens.contains(&span.end) {
            StatementKind::BraceOpen
        } else if self.brace_closes.contains(&span.start) {
            StatementKind::BraceClose
        } else {
            StatementKind::Code
        }
    }
}

/// Nesting carried across lines.
#[derive(Default)]
struct Nesting {
    /// Open brackets, so a `;` inside a multi-line `-> { a; b }` does not cut a `gem` call off
    /// from its later `source:` option.
    brackets: usize,
    /// Open `{ }` DSL blocks, which are not brackets: statements inside them are split.
    brace_blocks: usize,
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

fn scan_line<'a>(line: &'a str, from: usize, nesting: &mut Nesting) -> ScannedLine<'a> {
    let bytes = line.as_bytes();
    let mut scanned = ScannedLine::default();
    // A new `gem` or `end` line resynchronizes after an unbalanced bracket.
    if matches!(first_word(line), "gem" | "end") {
        nesting.brackets = 0;
    }
    let mut statement_start = from;
    let mut inline_block = false;
    let mut at = from;

    while let Some(&byte) = bytes.get(at) {
        let previous = at.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        match byte {
            b'#' => break,
            b'\'' | b'"' => {
                let Some(literal) = read_string_literal(line, at, ScanSyntax::Ruby) else {
                    let statement = line.get(statement_start..at).unwrap_or_default();
                    if first_word(statement) != "gem" && may_open_multiline_string(line, at) {
                        scanned.open_quote = Some(at);
                    }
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
            b'{' if nesting.brackets == 0 && opens_call_block(line, statement_start, at) => {
                let body = block_body_start(line, at + 1);
                scanned.cuts.push(at..body);
                scanned.brace_opens.push(at);
                nesting.brace_blocks += 1;
                statement_start = body;
                at = body;
                continue;
            }
            b'}' if nesting.brackets == 0 && nesting.brace_blocks > 0 => {
                scanned.cuts.extend([at..at, at + 1..at + 1]);
                scanned.brace_closes.push(at);
                nesting.brace_blocks -= 1;
                statement_start = at + 1;
            }
            b'(' | b'[' | b'{' => nesting.brackets += 1,
            b')' | b']' | b'}' => nesting.brackets = nesting.brackets.saturating_sub(1),
            b';' if nesting.brackets == 0 => {
                scanned.cuts.push(at..at + 1);
                statement_start = at + 1;
            }
            _ if is_word_byte(byte) => {
                let end = at + word_len(bytes.get(at..).unwrap_or_default());
                let is_keyword = nesting.brackets == 0
                    && !matches!(previous, Some(b'.' | b':' | b'@' | b'$'))
                    && bytes.get(end) != Some(&b':');
                match line.get(at..end) {
                    Some("do") if is_keyword => {
                        let statement = line.get(statement_start..at).unwrap_or_default();
                        // Any block opener, as in the multi-line form, `git_source` names
                        // included; a `gem` line must stay whole to be read.
                        if first_word(statement) != "gem"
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

/// Whether the `{` at `at` follows a parenthesized call, `github("a/b") {`. Without
/// parentheses Ruby binds the brace to the last argument instead, and a `gem` line must stay
/// whole to be read.
fn opens_call_block(line: &str, statement_start: usize, at: usize) -> bool {
    line.get(statement_start..at).is_some_and(|statement| {
        let statement = statement.trim();
        let method = first_word(statement);
        !method.is_empty()
            && method != "gem"
            && statement.ends_with(')')
            && statement
                .strip_prefix(method)
                .is_some_and(|arguments| arguments.trim_start().starts_with('('))
    })
}

/// Whether the unclosed quote at `at` is surely the start of a string: it follows an operator,
/// and nothing earlier on the line could make it part of a regex, `%` literal or `?'`. A wrong
/// yes hides `gem` lines, a wrong no only reads string text as code.
fn may_open_multiline_string(line: &str, at: usize) -> bool {
    line.get(..at).is_some_and(|before| {
        !before.contains(['/', '%', '?'])
            && (before.trim_end().ends_with(['=', '(', ',', '+'])
                || before.trim_end().ends_with("<<"))
    })
}

/// Where a brace block's body starts, past any `|params|`.
fn block_body_start(line: &str, after_brace: usize) -> usize {
    let rest = line.get(after_brace..).unwrap_or_default();
    rest.trim_start()
        .strip_prefix('|')
        .and_then(|params| params.split_once('|'))
        .map_or(after_brace, |(_, body)| line.len() - body.len())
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
            .map(|statement| {
                lexed
                    .text
                    .get(statement.span.clone())
                    .unwrap()
                    .trim()
                    .to_owned()
            })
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
    fn splits_brace_blocks() {
        assert_eq!(
            statements("group(:a) { platforms(:ruby) { gem 'a' }; gem 'b' }"),
            [
                "group(:a)",
                "platforms(:ruby)",
                "gem 'a'",
                "}",
                "gem 'b'",
                "}"
            ]
        );
        assert_eq!(
            statements("gem 'a', install_if: -> { true }"),
            ["gem 'a', install_if: -> { true }"]
        );
    }

    #[test]
    fn stops_at_end_marker_and_skips_multiline_strings() {
        assert_eq!(statements("gem 'a'\n__END__\ngem 'b'"), ["gem 'a'"]);
        assert_eq!(
            statements("x = \"\ngem 'fake'\n\" ; gem 'a'"),
            ["x = \"", "gem 'a'"]
        );
        // A half-typed quote hides nothing.
        assert_eq!(
            statements("source \"https://x\ngem \"a\""),
            ["source \"https://x", "gem \"a\""]
        );
    }

    /// Every quote here finds the same far, implausible closer.
    #[test]
    fn closer_searches_stay_within_budget() {
        let source = "x \\\"\n".repeat(10_000) + "\"z\n";
        let mut strings = MultilineStrings::default();
        for (at, _) in source.match_indices('"') {
            strings.open(&source, at);
        }
        assert!(strings.scanned <= source.len() * (SCAN_BUDGET_FACTOR + 1));
        assert_eq!(lex(&source).statements.len(), 10_001);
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
