//! Splits a `Gemfile` into the Ruby statements the line-based [`crate::parser`] reads.
//!
//! Uses a single-pass stateful scanner (`LexMode`) to track Ruby literals across lines
//! (`'...'`, `"..."`, `` `...` ``, `/.../`, `%q`/`%Q`/`%w`/`%W`/`%i`/`%I`/`%r`/`%x`/`%s`/bare `%`,
//! heredoc bodies, `#{...}` interpolations, and `=begin`/`=end` block comments), dropping non-code
//! text and everything from `__END__`, separating statements on `;` or `{ }`/`do ... end` blocks,
//! and rewriting single-line `%q`/`%Q` literals as ordinary quoted strings.
//!
//! If a non-block-comment multi-line literal reaches EOF unclosed, the scanner rolls back only the
//! unclosed tail from its opening newline and re-scans it in strictly single-line mode (`O(|input|)`
//! worst case) so a half-typed quote or `<<` shift cannot hide the rest of the file.

use std::ops::Range;

/// Maximum nesting depth for interpolated Ruby expressions (`#{...}`) and stacked modes,
/// bounding memory and work on adversarial inputs.
const MAX_LEX_NESTING_DEPTH: usize = 64;

/// Maximum prefix chain length (`\C-`, `\M-`) skipped inside a `?\...` character literal.
const MAX_CHAR_ESCAPE_PREFIXES: usize = 4;

/// A `Gemfile` prepared for line-based parsing.
pub(crate) struct Lexed {
    /// The source with single-line `%q`/`%Q` delimiters rewritten; byte offsets match the original.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Indent {
    /// `<<ID`: the terminator starts at column 0.
    Flush,
    /// `<<-ID` / `<<~ID`: the terminator may be indented.
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeredocSpec<'a> {
    terminator: &'a str,
    indent: Indent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PercentRewrite {
    NonInterpolated,
    Interpolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuotedKind {
    Delimiter,
    Regex,
    Percent { rewrite: Option<PercentRewrite> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QuotedSpec {
    open: Option<u8>,
    close: u8,
    delim_depth: usize,
    interpolated: bool,
    kind: QuotedKind,
    rewrite_start: Option<usize>,
}

/// Active lexer state on the mode stack; an empty stack represents [`LexMode::Normal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexMode<'a> {
    Normal,
    BlockComment,
    Quoted(QuotedSpec),
    InterpolationBrace { brace_depth: usize },
    HeredocBody(HeredocSpec<'a>),
}

/// Token context used to disambiguate `/` (regex vs division) and `%` (literal vs modulo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlashContext {
    RegexAllowed,
    AfterIdentTight,
    AfterIdentSpaced,
    DivisionOnly,
}

/// Nesting carried across lines in normal code.
#[derive(Default, Clone, Copy)]
struct Nesting {
    /// Open brackets, so a `;` inside a multi-line `-> { a; b }` does not cut a `gem` call off
    /// from its later `source:` option.
    brackets: usize,
    /// Open `{ }` DSL blocks, which are not brackets: statements inside them are split.
    brace_blocks: usize,
}

#[derive(Clone, Copy)]
struct RollbackPoint {
    start: usize,
    stmt_len: usize,
    rewrite_len: usize,
    nesting: Nesting,
}

/// Scans `content` once, carrying Ruby literal state across lines and rolling back an
/// unterminated non-comment tail in strictly single-line mode.
pub(crate) fn lex(content: &str) -> Lexed {
    let mut scanner = Scanner::default();
    scanner.scan_from(0, content);

    if let Some(rb) = scanner.rollback.take() {
        scanner.statements.truncate(rb.stmt_len);
        scanner.rewrites.truncate(rb.rewrite_len);
        scanner.nesting = rb.nesting;
        scanner.modes.clear();
        scanner.single_line_only = true;
        if let Some(tail) = content.get(rb.start..) {
            scanner.scan_from(rb.start, tail);
        }
    }

    let mut text = content.as_bytes().to_vec();
    for (at, byte) in scanner.rewrites {
        if let Some(slot) = text.get_mut(at) {
            *slot = byte;
        }
    }
    // Only ASCII bytes replace ASCII bytes, so the buffer stays valid UTF-8.
    let text = String::from_utf8(text).unwrap_or_else(|_| content.to_owned());
    Lexed {
        text,
        statements: scanner.statements,
    }
}

#[derive(Default)]
struct Scanner<'a> {
    modes: Vec<LexMode<'a>>,
    nesting: Nesting,
    rewrites: Vec<(usize, u8)>,
    statements: Vec<Statement>,
    rollback: Option<RollbackPoint>,
    single_line_only: bool,
}

impl<'a> Scanner<'a> {
    fn current_mode(&self) -> LexMode<'a> {
        self.modes.last().copied().unwrap_or(LexMode::Normal)
    }

    fn update_rollback_after_pop(&mut self, next_line_start: usize) {
        if self.modes.is_empty() {
            self.rollback = None;
        } else if !matches!(self.current_mode(), LexMode::BlockComment) {
            self.rollback = Some(RollbackPoint {
                start: next_line_start,
                stmt_len: self.statements.len(),
                rewrite_len: self.rewrites.len(),
                nesting: self.nesting,
            });
        }
    }

    fn scan_from(&mut self, base_offset: usize, input: &'a str) {
        let mut offset = base_offset;

        for raw in input.split_inclusive('\n') {
            let start = offset;
            offset += raw.len();
            let line = raw.strip_suffix('\n').unwrap_or(raw);
            let line = line.strip_suffix('\r').unwrap_or(line);

            match self.current_mode() {
                LexMode::BlockComment => {
                    if is_comment_marker(line, "=end") {
                        self.modes.pop();
                    }
                    continue;
                }
                LexMode::HeredocBody(spec) => {
                    let matched = match spec.indent {
                        Indent::Flush => line == spec.terminator,
                        Indent::Any => line.trim() == spec.terminator,
                    };
                    if matched {
                        self.modes.pop();
                        self.update_rollback_after_pop(offset);
                    }
                    continue;
                }
                LexMode::Normal => {
                    if is_comment_marker(line, "=begin") {
                        self.modes.push(LexMode::BlockComment);
                        continue;
                    }
                    // Ruby stops reading here; the rest is the `DATA` section.
                    if line == "__END__" {
                        break;
                    }
                }
                LexMode::Quoted(_) | LexMode::InterpolationBrace { .. } => {}
            }

            if self.modes.is_empty() && matches!(first_word(line), "gem" | "end") {
                self.nesting.brackets = 0;
            }

            let line_scan = self.scan_line_chars(line);
            for &(at, byte) in &line_scan.rewrites {
                self.rewrites.push((start + at, byte));
            }
            if let Some(from) = line_scan.code_start {
                let empty_closing_tail = from > 0
                    && line_scan.cuts.is_empty()
                    && line.get(from..).is_some_and(|tail| tail.trim().is_empty());
                if !empty_closing_tail {
                    self.statements
                        .extend(
                            split_at(line, from, &line_scan.cuts)
                                .into_iter()
                                .map(|span| Statement {
                                    kind: line_scan.kind_of(&span),
                                    span: start + span.start..start + span.end,
                                }),
                        );
                }
            }

            if self.single_line_only {
                self.modes.clear();
                continue;
            }

            for mode in &mut self.modes {
                if let LexMode::Quoted(spec) = mode {
                    spec.rewrite_start = None;
                }
            }
            for heredoc in line_scan.heredocs.into_iter().rev() {
                if self.modes.len() < MAX_LEX_NESTING_DEPTH {
                    self.modes.push(LexMode::HeredocBody(heredoc));
                }
            }
            if !self.modes.is_empty()
                && !matches!(self.current_mode(), LexMode::BlockComment)
                && self.rollback.is_none()
            {
                self.rollback = Some(RollbackPoint {
                    start: offset,
                    stmt_len: self.statements.len(),
                    rewrite_len: self.rewrites.len(),
                    nesting: self.nesting,
                });
            }
        }
    }

    fn scan_line_chars(&mut self, line: &'a str) -> LineScan<'a> {
        let bytes = line.as_bytes();
        let mut line_scan = LineScan {
            code_start: self.modes.is_empty().then_some(0),
            ..LineScan::default()
        };
        let mut statement_start = 0usize;
        let mut inline_block = false;
        let mut slash_ctx = SlashContext::RegexAllowed;
        let mut at = 0usize;

        while at < bytes.len() {
            match self.current_mode() {
                LexMode::Quoted(_) => {
                    at = self.step_quoted(
                        line,
                        at,
                        &mut line_scan,
                        &mut statement_start,
                        &mut slash_ctx,
                    );
                }
                LexMode::Normal => {
                    let Some(next) = self.step_code(
                        line,
                        at,
                        true,
                        &mut line_scan,
                        &mut statement_start,
                        &mut inline_block,
                        &mut slash_ctx,
                    ) else {
                        break;
                    };
                    at = next;
                }
                LexMode::InterpolationBrace { .. } => {
                    let Some(next) = self.step_code(
                        line,
                        at,
                        false,
                        &mut line_scan,
                        &mut statement_start,
                        &mut inline_block,
                        &mut slash_ctx,
                    ) else {
                        break;
                    };
                    at = next;
                }
                LexMode::BlockComment | LexMode::HeredocBody(_) => break,
            }
        }
        line_scan
    }

    fn step_quoted(
        &mut self,
        line: &str,
        at: usize,
        line_scan: &mut LineScan<'a>,
        statement_start: &mut usize,
        slash_ctx: &mut SlashContext,
    ) -> usize {
        let bytes = line.as_bytes();
        let Some(&byte) = bytes.get(at) else {
            return line.len();
        };
        let modes_len = self.modes.len();
        let Some(LexMode::Quoted(spec)) = self.modes.last_mut() else {
            return at + utf8_char_len(line, at);
        };

        if byte == b'\\' {
            let escaped_len = line
                .get(at + 1..)
                .and_then(|rest| rest.chars().next())
                .map_or(0, char::len_utf8);
            return at + 1 + escaped_len;
        }
        if spec.interpolated && byte == b'#' {
            if bytes.get(at + 1) == Some(&b'{') && modes_len < MAX_LEX_NESTING_DEPTH {
                spec.rewrite_start = None;
                self.modes
                    .push(LexMode::InterpolationBrace { brace_depth: 0 });
                *slash_ctx = SlashContext::RegexAllowed;
                return at + 2;
            }
            // Bare `#`, `#$var`, or `#@var` inside an interpolated literal never starts a comment.
            return at + 1;
        }
        if byte == spec.close {
            if spec.delim_depth == 0 {
                let closed = *spec;
                self.modes.pop();
                if let QuotedKind::Percent { rewrite: Some(rw) } = closed.kind
                    && let Some(pct_start) = closed.rewrite_start
                    && let Some(content) = bytes.get(pct_start + 3..at)
                {
                    let preferred = match rw {
                        PercentRewrite::Interpolated => *b"\"'",
                        PercentRewrite::NonInterpolated => *b"'\"",
                    };
                    if let Some(quote) = preferred.into_iter().find(|q| !content.contains(q)) {
                        line_scan.rewrites.extend([
                            (pct_start, b' '),
                            (pct_start + 1, b' '),
                            (pct_start + 2, quote),
                            (at, quote),
                        ]);
                    }
                }
                if self.modes.is_empty() {
                    self.rollback = None;
                    if line_scan.code_start.is_none() {
                        line_scan.code_start = Some(at + 1);
                        *statement_start = at + 1;
                    }
                }
                *slash_ctx = SlashContext::DivisionOnly;
                return at + 1;
            }
            spec.delim_depth -= 1;
            return at + 1;
        }
        if spec.open == Some(byte) {
            spec.delim_depth = spec.delim_depth.saturating_add(1);
            return at + 1;
        }
        at + utf8_char_len(line, at)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "single-pass line scanner state threaded without extra heap allocations"
    )]
    fn step_code(
        &mut self,
        line: &'a str,
        at: usize,
        in_normal: bool,
        line_scan: &mut LineScan<'a>,
        statement_start: &mut usize,
        inline_block: &mut bool,
        slash_ctx: &mut SlashContext,
    ) -> Option<usize> {
        let bytes = line.as_bytes();
        let byte = *bytes.get(at)?;
        let previous = at.checked_sub(1).and_then(|i| bytes.get(i)).copied();

        match byte {
            b'#' => None,
            b'\'' | b'"' | b'`' => {
                if self.modes.len() < MAX_LEX_NESTING_DEPTH {
                    self.modes.push(LexMode::Quoted(QuotedSpec {
                        open: None,
                        close: byte,
                        delim_depth: 0,
                        interpolated: byte != b'\'',
                        kind: QuotedKind::Delimiter,
                        rewrite_start: None,
                    }));
                }
                Some(at + 1)
            }
            b'%' => {
                if let Some((spec, next)) =
                    try_open_percent_literal(bytes, at, *slash_ctx, in_normal)
                {
                    if self.modes.len() < MAX_LEX_NESTING_DEPTH {
                        self.modes.push(LexMode::Quoted(spec));
                    }
                    Some(next)
                } else {
                    *slash_ctx = SlashContext::RegexAllowed;
                    Some(at + 1)
                }
            }
            b'/' => {
                if is_regex_slash(bytes, at, *slash_ctx) {
                    if self.modes.len() < MAX_LEX_NESTING_DEPTH {
                        self.modes.push(LexMode::Quoted(QuotedSpec {
                            open: None,
                            close: b'/',
                            delim_depth: 0,
                            interpolated: true,
                            kind: QuotedKind::Regex,
                            rewrite_start: None,
                        }));
                    }
                } else {
                    *slash_ctx = SlashContext::RegexAllowed;
                }
                Some(at + 1)
            }
            b'?' => {
                if let Some(next) = try_skip_char_literal(line, at, previous) {
                    *slash_ctx = SlashContext::DivisionOnly;
                    Some(next)
                } else {
                    *slash_ctx = if previous.is_some_and(is_word_byte) {
                        SlashContext::AfterIdentTight
                    } else {
                        SlashContext::RegexAllowed
                    };
                    Some(at + 1)
                }
            }
            b'<' => {
                if !self.single_line_only
                    && let Some((heredoc, end)) = heredoc_opener(line, at)
                {
                    line_scan.heredocs.push(heredoc);
                    *slash_ctx = SlashContext::DivisionOnly;
                    Some(end)
                } else {
                    *slash_ctx = SlashContext::RegexAllowed;
                    Some(at + 1)
                }
            }
            b'{' => Some(self.step_open_brace(
                line,
                at,
                in_normal,
                line_scan,
                statement_start,
                slash_ctx,
            )),
            b'}' => {
                self.step_close_brace(in_normal, at, line_scan, statement_start, slash_ctx);
                Some(at + 1)
            }
            b'(' | b'[' => {
                if in_normal {
                    self.nesting.brackets += 1;
                }
                *slash_ctx = SlashContext::RegexAllowed;
                Some(at + 1)
            }
            b')' | b']' => {
                if in_normal {
                    self.nesting.brackets = self.nesting.brackets.saturating_sub(1);
                }
                *slash_ctx = SlashContext::DivisionOnly;
                Some(at + 1)
            }
            b';' => {
                if in_normal && self.nesting.brackets == 0 {
                    line_scan.cuts.push(at..at + 1);
                    *statement_start = at + 1;
                }
                *slash_ctx = SlashContext::RegexAllowed;
                Some(at + 1)
            }
            b' ' | b'\t' | b'\r' => {
                if *slash_ctx == SlashContext::AfterIdentTight {
                    *slash_ctx = SlashContext::AfterIdentSpaced;
                }
                Some(at + 1)
            }
            b'!' => {
                *slash_ctx = if previous.is_some_and(is_word_byte) {
                    SlashContext::AfterIdentTight
                } else {
                    SlashContext::RegexAllowed
                };
                Some(at + 1)
            }
            _ if is_word_byte(byte) => Some(self.step_word(
                line,
                at,
                previous,
                in_normal,
                line_scan,
                statement_start,
                inline_block,
                slash_ctx,
            )),
            _ => {
                *slash_ctx = SlashContext::RegexAllowed;
                Some(at + utf8_char_len(line, at))
            }
        }
    }

    fn step_open_brace(
        &mut self,
        line: &str,
        at: usize,
        in_normal: bool,
        line_scan: &mut LineScan<'a>,
        statement_start: &mut usize,
        slash_ctx: &mut SlashContext,
    ) -> usize {
        *slash_ctx = SlashContext::RegexAllowed;
        if in_normal {
            if self.nesting.brackets == 0 && opens_call_block(line, *statement_start, at) {
                let body = block_body_start(line, at + 1);
                line_scan.cuts.push(at..body);
                line_scan.brace_opens.push(at);
                self.nesting.brace_blocks += 1;
                *statement_start = body;
                return body;
            }
            self.nesting.brackets += 1;
        } else if let Some(LexMode::InterpolationBrace { brace_depth }) = self.modes.last_mut() {
            *brace_depth = brace_depth.saturating_add(1);
        }
        at + 1
    }

    fn step_close_brace(
        &mut self,
        in_normal: bool,
        at: usize,
        line_scan: &mut LineScan<'a>,
        statement_start: &mut usize,
        slash_ctx: &mut SlashContext,
    ) {
        if in_normal {
            if self.nesting.brackets == 0 && self.nesting.brace_blocks > 0 {
                line_scan.cuts.extend([at..at, at + 1..at + 1]);
                line_scan.brace_closes.push(at);
                self.nesting.brace_blocks -= 1;
                *statement_start = at + 1;
            } else {
                self.nesting.brackets = self.nesting.brackets.saturating_sub(1);
            }
            *slash_ctx = SlashContext::DivisionOnly;
        } else if let Some(LexMode::InterpolationBrace { brace_depth }) = self.modes.last_mut() {
            if *brace_depth > 0 {
                *brace_depth -= 1;
                *slash_ctx = SlashContext::DivisionOnly;
            } else {
                self.modes.pop();
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "word scanning updates statement boundaries and regex context together"
    )]
    fn step_word(
        &self,
        line: &str,
        at: usize,
        previous: Option<u8>,
        in_normal: bool,
        line_scan: &mut LineScan<'a>,
        statement_start: &mut usize,
        inline_block: &mut bool,
        slash_ctx: &mut SlashContext,
    ) -> usize {
        let bytes = line.as_bytes();
        let end = at + word_len(bytes.get(at..).unwrap_or_default());
        let word = line.get(at..end).unwrap_or_default();
        let is_keyword_pos =
            !matches!(previous, Some(b'.' | b':' | b'@' | b'$')) && bytes.get(end) != Some(&b':');
        if in_normal && self.nesting.brackets == 0 && is_keyword_pos {
            match word {
                "do" => {
                    let statement = line.get(*statement_start..at).unwrap_or_default();
                    // Any block opener, as in the multi-line form, `git_source` names included;
                    // a `gem` line must stay whole to be read.
                    if first_word(statement) != "gem"
                        && let Some(body) = inline_body_start(line, end)
                    {
                        line_scan.cuts.push(body..body);
                        *statement_start = body;
                        *inline_block = true;
                        *slash_ctx = SlashContext::RegexAllowed;
                        return body;
                    }
                }
                "end" if *inline_block => {
                    line_scan.cuts.push(at..at);
                    *statement_start = at;
                }
                _ => {}
            }
        }
        *slash_ctx = if bytes.get(at).is_some_and(u8::is_ascii_digit) {
            SlashContext::DivisionOnly
        } else if is_keyword_pos && is_expression_keyword(word) {
            SlashContext::RegexAllowed
        } else {
            SlashContext::AfterIdentTight
        };
        end
    }
}

fn utf8_char_len(line: &str, at: usize) -> usize {
    if line.as_bytes().get(at).is_some_and(u8::is_ascii) {
        1
    } else {
        line.get(at..)
            .and_then(|rest| rest.chars().next())
            .map_or(1, char::len_utf8)
    }
}

fn paired_delimiter(open: u8) -> (Option<u8>, u8) {
    match open {
        b'(' => (Some(b'('), b')'),
        b'[' => (Some(b'['), b']'),
        b'{' => (Some(b'{'), b'}'),
        b'<' => (Some(b'<'), b'>'),
        other => (None, other),
    }
}

fn try_open_percent_literal(
    bytes: &[u8],
    at: usize,
    slash_ctx: SlashContext,
    allow_rewrite: bool,
) -> Option<(QuotedSpec, usize)> {
    if slash_ctx == SlashContext::AfterIdentTight {
        return None;
    }
    let next = *bytes.get(at + 1)?;
    let (tag_len, interpolated, rewrite) = match next {
        b'q' => (
            1,
            false,
            allow_rewrite.then_some(PercentRewrite::NonInterpolated),
        ),
        b'Q' => (
            1,
            true,
            allow_rewrite.then_some(PercentRewrite::Interpolated),
        ),
        b'w' | b'i' | b's' => (1, false, None),
        b'W' | b'I' | b'r' | b'x' => (1, true, None),
        open if open.is_ascii_punctuation()
            && open != b'='
            && matches!(
                slash_ctx,
                SlashContext::RegexAllowed | SlashContext::AfterIdentSpaced
            ) =>
        {
            (0, true, None)
        }
        _ => return None,
    };
    let delim_at = at + 1 + tag_len;
    let open = *bytes.get(delim_at)?;
    if !open.is_ascii_punctuation() {
        return None;
    }
    let (paired_open, close) = paired_delimiter(open);
    let spec = QuotedSpec {
        open: paired_open,
        close,
        delim_depth: 0,
        interpolated,
        kind: QuotedKind::Percent { rewrite },
        rewrite_start: rewrite.map(|_| at),
    };
    Some((spec, delim_at + 1))
}

fn is_regex_slash(bytes: &[u8], at: usize, slash_ctx: SlashContext) -> bool {
    match slash_ctx {
        SlashContext::RegexAllowed => true,
        SlashContext::AfterIdentSpaced => bytes
            .get(at + 1)
            .is_some_and(|&next| !next.is_ascii_whitespace() && next != b'='),
        SlashContext::AfterIdentTight | SlashContext::DivisionOnly => false,
    }
}

fn try_skip_char_literal(line: &str, at: usize, previous: Option<u8>) -> Option<usize> {
    if previous.is_some_and(is_word_byte) {
        return None;
    }
    let bytes = line.as_bytes();
    let next = *bytes.get(at + 1)?;
    if next.is_ascii_whitespace() {
        return None;
    }
    if next == b'\\' {
        let mut cur = at + 2;
        if bytes.get(cur) == Some(&b'u') && bytes.get(cur + 1) == Some(&b'{') {
            cur += 2;
            while let Some(&b) = bytes.get(cur) {
                cur += 1;
                if b == b'}' {
                    break;
                }
            }
            return Some(cur);
        }
        for _ in 0..MAX_CHAR_ESCAPE_PREFIXES {
            if line
                .get(cur..)
                .is_some_and(|rest| rest.starts_with("C-") || rest.starts_with("M-"))
            {
                cur += 2;
                if bytes.get(cur) == Some(&b'\\') {
                    cur += 1;
                }
            } else if bytes.get(cur) == Some(&b'c') && cur + 1 < line.len() {
                cur += 1;
                if bytes.get(cur) == Some(&b'\\') {
                    cur += 1;
                }
            } else {
                break;
            }
        }
        if cur < line.len() {
            cur += utf8_char_len(line, cur);
        }
        return Some(cur.min(line.len()));
    }
    Some(at + 1 + utf8_char_len(line, at + 1))
}

fn is_expression_keyword(word: &str) -> bool {
    matches!(
        word,
        "and"
            | "begin"
            | "case"
            | "do"
            | "else"
            | "elsif"
            | "ensure"
            | "if"
            | "in"
            | "not"
            | "or"
            | "rescue"
            | "return"
            | "then"
            | "unless"
            | "until"
            | "when"
            | "while"
            | "yield"
    )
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
struct LineScan<'a> {
    /// Separators between statements: `;`, a block's `{`, or an empty range next to `do` /
    /// `end` / `}`.
    cuts: Vec<Range<usize>>,
    heredocs: Vec<HeredocSpec<'a>>,
    rewrites: Vec<(usize, u8)>,
    /// Offsets of the `{` and `}` that open and close a DSL block.
    brace_opens: Vec<usize>,
    brace_closes: Vec<usize>,
    /// Byte offset on this line where top-level code started (if any).
    code_start: Option<usize>,
}

impl LineScan<'_> {
    fn kind_of(&self, span: &Range<usize>) -> StatementKind {
        if self.brace_opens.binary_search(&span.end).is_ok() {
            StatementKind::BraceOpen
        } else if self.brace_closes.binary_search(&span.start).is_ok() {
            StatementKind::BraceClose
        } else {
            StatementKind::Code
        }
    }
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

/// A heredoc opener at `at` (`<<ID`, `<<-ID`, `<<~'ID'`) and the offset past it.
fn heredoc_opener(line: &str, at: usize) -> Option<(HeredocSpec<'_>, usize)> {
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
    (!terminator.is_empty()).then_some((HeredocSpec { terminator, indent }, end))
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
        // Bare call opening quote closes on line 2's opening quote (#2540).
        assert_eq!(
            statements("source \"https://x\ngem \"a\""),
            ["source \"https://x", "a\""]
        );
        // An actually unterminated quote rolls back its tail in single-line mode.
        assert_eq!(
            statements("source \"https://x\ngem 'a'"),
            ["source \"https://x", "gem 'a'"]
        );
    }

    #[test]
    fn unclosed_literals_roll_back_in_linear_time() {
        let source = "x = \"\n".to_owned() + &"gem 'a'\n".repeat(10_000);
        let stmts = statements(&source);
        assert_eq!(stmts.len(), 10_001);
        assert_eq!(stmts.last().map(String::as_str), Some("gem 'a'"));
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

    #[test]
    fn handles_ruby_percent_regex_char_interpolation_and_utf8_edge_cases() {
        // % modulo vs percent literal (%s non-interpolated, %W/%I/%r/%x interpolated)
        assert_eq!(
            statements("a = 10 % 2\nx %= 3\ny = %s(\n#{gem 'fake'}\n)\ngem 'rack'"),
            ["a = 10 % 2", "x %= 3", "y = %s(", "gem 'rack'"]
        );
        assert_eq!(
            statements("x = %W(\n#{\n  '}'\n}\ngem 'fake'\n)\ngem 'a'"),
            ["x = %W(", "gem 'a'"]
        );
        assert_eq!(
            statements(
                "x = %I(\ngem 'fake'\n)\ny = %r(\n/#{}/gem 'fake'\n)\nz = %x(\ngem 'fake'\n)\ngem 'a'"
            ),
            ["x = %I(", "y = %r(", "z = %x(", "gem 'a'"]
        );
        // Division / vs regex /
        assert_eq!(
            statements("x = a / 2\ny = b / 3\ngem 'rack'"),
            ["x = a / 2", "y = b / 3", "gem 'rack'"]
        );
        assert_eq!(
            statements("x = /\ngem 'fake'\n/\ngem 'rack'"),
            ["x = /", "gem 'rack'"]
        );
        // ? ternary vs char literal (including ?\\, ?\C-\\, ?\M-\C-\\, ?\C-\")
        assert_eq!(
            statements("x = cond ? ?' : ?\"\ny = ?\\'\ngem 'rack'"),
            ["x = cond ? ?' : ?\"", "y = ?\\'", "gem 'rack'"]
        );
        assert_eq!(
            statements("x = ?\\\\; gem \"rack\", \"1.0.0\""),
            ["x = ?\\\\", "gem \"rack\", \"1.0.0\""]
        );
        assert_eq!(
            statements("x = ?\\\\; p \"ok\"\ngem 'rails'"),
            ["x = ?\\\\", "p \"ok\"", "gem 'rails'"]
        );
        assert_eq!(
            statements("x = ?\\C-\\\\; y = ?\\M-\\C-\\\\; z = ?\\C-\\\"; gem 'rack'"),
            [
                "x = ?\\C-\\\\",
                "y = ?\\M-\\C-\\\\",
                "z = ?\\C-\\\"",
                "gem 'rack'"
            ]
        );
        // UTF-8 escape and bare # inside string
        assert_eq!(
            statements("puts \"\\🚀 # bare\ngem 'fake'\n\"\ngem 'rack'"),
            ["puts \"\\🚀 # bare", "gem 'rack'"]
        );
        // Interpolation nesting depth is bounded at MAX_LEX_NESTING_DEPTH without panic
        let depth = MAX_LEX_NESTING_DEPTH + 10;
        let deep = format!("{}1{}\ngem 'a'", "\"#{".repeat(depth), "}\"".repeat(depth));
        assert!(statements(&deep).iter().any(|s| s == "gem 'a'"));
        // Partial multi-heredoc rollback: closed <<A stays skipped, unclosed <<NEVER rolls back.
        assert_eq!(
            statements("f(<<A, <<NEVER)\ngem 'f1'\nA\ngem 'a'"),
            ["f(<<A, <<NEVER)", "gem 'a'"]
        );
        // Backslash at end of line escapes the newline, not the closing quote on the next line.
        assert_eq!(
            statements("x = \"hello \\\n\"\ngem 'rack'"),
            ["x = \"hello \\", "gem 'rack'"]
        );
        // Bare % literal and single-line %q with escaped quote
        assert_eq!(
            statements("x = %(\ngem 'fake'\n)\ngem 'rack'"),
            ["x = %(", "gem 'rack'"]
        );
        assert_eq!(statements("gem %q(a), %Q{b}"), ["gem   'a',   \"b\""]);
    }
}
