//! Byte-offset-preserving views of a Groovy/Kotlin build script, so that block and keyword
//! scanning never reads the inside of a comment or a string literal.

use crate::parser::notation::{Dsl, is_name_byte, multiline_template_end, string_end};
use std::ops::Range;

/// A build script with comments blanked, in two variants of the same byte length.
#[derive(Debug)]
pub(crate) struct MaskedSource {
    code: String,
    structure: String,
    /// Delimiter offsets of every blanked slashy string.
    slashy: Vec<(usize, usize)>,
    templates_skipped: bool,
    strings: Vec<StringSpan>,
}

/// One quoted string: its opening quote and, when terminated, its closing quote (the first byte
/// of a closing triple quote).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StringSpan {
    pub(crate) open: usize,
    pub(crate) close: Option<usize>,
}

/// A borrowed, equally sliced pair of [`MaskedSource`] variants.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Masked<'a> {
    /// Comments blanked, string literals intact: for reading values.
    pub(crate) code: &'a str,
    /// Comments and string contents blanked: for matching braces and keywords.
    pub(crate) structure: &'a str,
}

impl Masked<'_> {
    /// Both views cut to `range`; empty when the range is not valid in them.
    pub(super) fn slice(self, range: Range<usize>) -> Self {
        Self {
            code: self.code.get(range.clone()).unwrap_or_default(),
            structure: self.structure.get(range).unwrap_or_default(),
        }
    }
}

/// Bytes beyond one pass over the file that failed multi-line template searches may read.
const TEMPLATE_SEARCH_SLACK: usize = 64 * 1024;

/// Finds the ends of multi-line templates. Failed searches share one budget, so that many
/// unterminated openers cannot make the scan quadratic.
struct TemplateSearch {
    budget: usize,
    /// Set once a template could not be searched for: the views may then be wrong.
    skipped: bool,
}

impl TemplateSearch {
    fn end(&mut self, bytes: &[u8], open: usize) -> Option<usize> {
        // Only a line with `${` can continue; this look is linear, as a miss skips the line.
        let line = bytes.get(open..find_or_end(bytes, open, b"\n"))?;
        if !line.windows(2).any(|pair| pair == b"${") {
            return None;
        }
        let end = bytes.len().min(open.saturating_add(self.budget));
        match multiline_template_end(bytes, open, end) {
            Ok(close) => Some(close),
            Err(stop) => {
                self.skipped |= stop >= end && end < bytes.len();
                self.budget = self.budget.saturating_sub(stop.saturating_sub(open));
                None
            }
        }
    }
}

fn blank(bytes: &mut [u8], range: Range<usize>) {
    for byte in bytes.get_mut(range).into_iter().flatten() {
        if !matches!(*byte, b'\n' | b'\r') {
            *byte = b' ';
        }
    }
}

/// Offset of the first `needle` at or after `from`, or the end of `bytes`.
fn find_or_end(bytes: &[u8], from: usize, needle: &[u8]) -> usize {
    bytes
        .get(from..)
        .and_then(|rest| rest.windows(needle.len()).position(|w| w == needle))
        .map_or(bytes.len(), |at| from + at)
}

/// End (just past the `*/`) of the block comment opened at `open`; Kotlin comments nest.
fn block_comment_end(bytes: &[u8], open: usize, dsl: Dsl) -> usize {
    if dsl == Dsl::Groovy {
        return (find_or_end(bytes, open + 2, b"*/") + 2).min(bytes.len());
    }
    let mut depth = 1usize;
    let mut i = open + 2;
    while let Some(pair) = bytes.get(i..i + 2) {
        match pair {
            b"/*" => depth += 1,
            b"*/" => depth -= 1,
            _ => {
                i += 1;
                continue;
            }
        }
        i += 2;
        if depth == 0 {
            return i;
        }
    }
    bytes.len()
}

/// Whether a `/` at `at` opens a Groovy slashy string: only where no operand precedes it on
/// its line, so it cannot be a division. `code` has its comments already blanked.
fn can_start_slashy(code: &[u8], at: usize) -> bool {
    let before = code.get(..at).unwrap_or_default().trim_ascii_end();
    let gap = code.get(before.len()..at).unwrap_or_default();
    // `i++ / 2` divides: a postfix operator ends an operand.
    let postfix = before.ends_with(b"++") || before.ends_with(b"--");
    gap.contains(&b'\n')
        || !postfix
            && before
                .last()
                .is_none_or(|last| b"=([{,;:~!&|?+-*%<>^".contains(last))
        || [b"return".as_slice(), b"case", b"assert"]
            .iter()
            .any(|keyword| {
                before
                    .strip_suffix(*keyword)
                    .is_some_and(ends_at_word_boundary)
            })
}

/// Whether a keyword following `head` is a whole word, not an identifier tail or a property.
fn ends_at_word_boundary(head: &[u8]) -> bool {
    head.last().is_none_or(|&b| !(is_name_byte(b) || b == b'.'))
}

/// Whether the `/` at `at` follows a token after which only a string can start, so the string
/// may span lines without risk of swallowing code after a division.
fn opens_multiline_slashy(code: &[u8], at: usize) -> bool {
    let before = code.get(..at).unwrap_or_default().trim_ascii_end();
    before
        .last()
        .is_some_and(|last| b"=([{,:~!&|?".contains(last))
}

/// Whether the `/` at `at` starts the argument of a paren-less call (`println /}/`): a space
/// before it and none after, following a name that begins the statement.
fn is_command_argument(code: &[u8], at: usize) -> bool {
    let before = code.get(..at).unwrap_or_default();
    if before.last() != Some(&b' ')
        || code
            .get(at + 1)
            .is_none_or(|&next| next.is_ascii_whitespace() || next == b'=')
    {
        return false;
    }
    let mut head = before.iter().rev().skip_while(|&&byte| byte == b' ');
    let mut name_start = None;
    let preceding = head.find(|&&byte| {
        let in_name = is_name_byte(byte);
        if in_name {
            name_start = Some(byte);
        }
        !in_name
    });
    // `head` stopped at the first byte before the name; skip its indentation.
    let preceding = preceding
        .into_iter()
        .chain(head)
        .find(|&&byte| !matches!(byte, b' ' | b'\t' | b'\r'));
    name_start.is_some_and(|byte| byte.is_ascii_alphabetic())
        && preceding.is_none_or(|&byte| matches!(byte, b'\n' | b'{' | b';'))
}

/// Index of the `/` closing the slashy string opened at `open`, `None` past the line end unless
/// `multiline`. A `/` on a later line closes only before a statement or argument end, so a
/// string still being typed does not swallow code up to some URL or comment.
fn slashy_end(bytes: &[u8], open: usize, multiline: bool) -> Option<usize> {
    let mut i = open + 1;
    let mut crossed_line = false;
    loop {
        match bytes.get(i)? {
            b'\n' if !multiline => return None,
            b'\n' => {
                crossed_line = true;
                i += 1;
            }
            b'\\' if bytes.get(i + 1) == Some(&b'/') => i += 2,
            b'/' => {
                return (!crossed_line || ends_expression(bytes, i + 1)).then_some(i);
            }
            _ => i += 1,
        }
    }
}

fn ends_expression(bytes: &[u8], from: usize) -> bool {
    bytes
        .get(from..)
        .unwrap_or_default()
        .iter()
        .find(|&&byte| !matches!(byte, b' ' | b'\t' | b'\r'))
        .is_none_or(|byte| b"\n),]};.".contains(byte))
}

/// Blanks the braces an unterminated string's remainder (`range`) opens, and those closing them,
/// so a half-typed `"${` does not shift the brace depth of the rest of the file (#2414).
fn blank_unterminated_braces(structure: &mut [u8], range: Range<usize>) {
    let mut depth = 0usize;
    for byte in structure.get_mut(range).into_iter().flatten() {
        match *byte {
            b'{' => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            _ => continue,
        }
        *byte = b' ';
    }
}

/// Index of the `/$` closing the dollar-slashy string opened at `open`.
fn dollar_slashy_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 2;
    loop {
        match bytes.get(i..i + 2)? {
            b"$$" | b"$/" => i += 2,
            b"/$" => return Some(i),
            _ => i += 1,
        }
    }
}

impl MaskedSource {
    /// Masks `content`. Strings follow [`string_end`], so a Kotlin `"${f("//")}"` template stays
    /// one string; an unterminated quote leaves the rest of its line untouched. Groovy slashy
    /// and dollar-slashy contents are blanked in both views, as no value is read from them.
    pub(crate) fn new(content: &str, dsl: Dsl) -> Self {
        let bytes = content.as_bytes();
        let mut code = bytes.to_vec();
        let mut structure = bytes.to_vec();
        let mut slashy = Vec::new();
        let mut strings = Vec::new();
        let mut templates = TemplateSearch {
            budget: bytes.len().saturating_add(TEMPLATE_SEARCH_SLACK),
            skipped: false,
        };
        let mut i = 0;
        // Cleared after the first unterminated `$/`, so later ones do not rescan the file.
        let mut dollar_slashy_closable = dsl == Dsl::Groovy;
        while let Some(&byte) = bytes.get(i) {
            let rest = bytes.get(i..).unwrap_or_default();
            i = if rest.starts_with(b"//") || rest.starts_with(b"/*") {
                let end = if rest.starts_with(b"//") {
                    find_or_end(bytes, i + 2, b"\n")
                } else {
                    block_comment_end(bytes, i, dsl)
                };
                blank(&mut code, i..end);
                blank(&mut structure, i..end);
                end
            } else if rest.starts_with(br#"""""#) || rest.starts_with(b"'''") {
                let close = find_or_end(bytes, i + 3, rest.get(..3).unwrap_or_default());
                blank(&mut structure, i + 3..close);
                strings.push(StringSpan {
                    open: i,
                    close: (close < bytes.len()).then_some(close),
                });
                (close + 3).min(bytes.len())
            } else if matches!(byte, b'"' | b'\'') {
                let close = string_end(bytes, i, bytes.len())
                    .or_else(|| (byte == b'"').then(|| templates.end(bytes, i)).flatten());
                strings.push(StringSpan { open: i, close });
                if let Some(close) = close {
                    blank(&mut structure, i + 1..close);
                    close + 1
                } else {
                    let end = find_or_end(bytes, i, b"\n");
                    blank_unterminated_braces(&mut structure, i..end);
                    // The statement lexer reads `code` and must not nest on them either.
                    blank_unterminated_braces(&mut code, i..end);
                    end
                }
            } else if dollar_slashy_closable
                && rest.starts_with(b"$/")
                && !i
                    .checked_sub(1)
                    .and_then(|before| bytes.get(before))
                    .is_some_and(|&b| is_name_byte(b))
            {
                if let Some(close) = dollar_slashy_end(bytes, i) {
                    blank(&mut code, i + 2..close);
                    blank(&mut structure, i + 2..close);
                    close + 2
                } else {
                    dollar_slashy_closable = false;
                    i + 2
                }
            } else if dsl == Dsl::Groovy
                && byte == b'/'
                && (can_start_slashy(&code, i) || is_command_argument(&code, i))
                && let Some(close) = slashy_end(bytes, i, opens_multiline_slashy(&code, i))
            {
                blank(&mut code, i + 1..close);
                blank(&mut structure, i + 1..close);
                slashy.push((i, close));
                close + 1
            } else {
                i + 1
            };
        }
        // Only whole characters between ASCII delimiters are blanked, so both stay UTF-8.
        Self {
            code: into_utf8(code),
            structure: into_utf8(structure),
            slashy,
            templates_skipped: templates.skipped,
            strings,
        }
    }

    /// Whether some multi-line template was given up on, so braces may be misread and no
    /// repository declaration can be trusted to be complete.
    pub(super) const fn templates_skipped(&self) -> bool {
        self.templates_skipped
    }

    /// Adapts the views for reading repository declarations: slashy strings become `"` strings
    /// in `code`, and the parentheses around a closure argument (`content({ })`) are blanked.
    /// A slashy string containing `"` stays blank, so its filter is unreadable.
    pub(super) fn for_repository_filters(&self, content: &str) -> Self {
        let mut code = self.code.clone().into_bytes();
        let mut structure = self.structure.clone().into_bytes();
        for &(open, close) in &self.slashy {
            let Some(text) = content.as_bytes().get(open + 1..close) else {
                continue;
            };
            if text.contains(&b'"') || text.contains(&b'\n') {
                continue;
            }
            if let Some(target) = code.get_mut(open + 1..close) {
                target.copy_from_slice(text);
                for at in [open, close] {
                    if let Some(byte) = code.get_mut(at) {
                        *byte = b'"';
                    }
                }
            }
        }
        for at in closure_parentheses(&structure) {
            for view in [&mut code, &mut structure] {
                if let Some(byte) = view.get_mut(at) {
                    *byte = b' ';
                }
            }
        }
        Self {
            code: into_utf8(code),
            structure: into_utf8(structure),
            slashy: self.slashy.clone(),
            templates_skipped: self.templates_skipped,
            strings: self.strings.clone(),
        }
    }

    /// The quoted strings of the source, in order.
    #[cfg(feature = "lsp-responses")]
    pub(crate) fn strings(&self) -> &[StringSpan] {
        &self.strings
    }

    /// Borrows both views.
    pub(crate) fn view(&self) -> Masked<'_> {
        Masked {
            code: &self.code,
            structure: &self.structure,
        }
    }
}

/// `bytes` as a string without copying them again when they are valid UTF-8, as blanking
/// whole characters keeps them.
fn into_utf8(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

/// Offsets of the `(` and `)` that enclose nothing but a `{ }` closure.
fn closure_parentheses(structure: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    // For each open brace, the `(` right before it.
    let mut braces = Vec::new();
    let mut paren = None;
    for (at, &byte) in structure.iter().enumerate() {
        match byte {
            b'{' => braces.push(paren),
            b'}' => {
                if let Some(Some(open)) = braces.pop() {
                    let rest = structure.get(at + 1..).unwrap_or_default();
                    let gap = rest.len() - rest.trim_ascii_start().len();
                    if rest.get(gap) == Some(&b')') {
                        offsets.extend([open, at + 1 + gap]);
                    }
                }
            }
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            paren = (byte == b'(').then_some(at);
        }
    }
    offsets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_comments_and_string_contents_preserving_offsets() {
        let content = "a(\"}é${f(\"//\")}\") // {\n/* } */ b('{') \"\"\"\n}\n\"\"\" 'open // x";
        let masked = MaskedSource::new(content, Dsl::Kotlin);
        let view = masked.view();
        assert_eq!(view.code.len(), content.len());
        assert_eq!(view.structure.len(), content.len());
        assert!(view.code.contains("\"}é${f(\"//\")}\""));
        assert!(!view.code.contains("// {"));
        assert!(!view.structure.contains(['{', '}']));
        assert!(view.structure.ends_with("'open // x"));
    }

    #[test]
    fn escaped_line_break_does_not_continue_a_string() {
        for content in ["'\\\n'", "\"\\\r\n\"", "\"\\\r\""] {
            assert_eq!(string_end(content.as_bytes(), 0, content.len()), None);
        }
        let triple = "\"\"\"a \\\n}\n\"\"\" {";
        let structure = MaskedSource::new(triple, Dsl::Kotlin);
        assert_eq!(structure.view().structure.matches(['{', '}']).count(), 1);
    }

    #[test]
    fn crafted_escaped_newlines_do_not_rescan_the_file() {
        for content in ["\\'\\\n".repeat(200_000), "\\\"\\\n".repeat(200_000)] {
            assert_eq!(
                MaskedSource::new(&content, Dsl::Kotlin)
                    .view()
                    .structure
                    .len(),
                content.len()
            );
        }
    }

    /// Every scanner stays linear on inputs that defeat a naive look-ahead. A quadratic one
    /// needs minutes on these sizes.
    #[test]
    fn adversarial_inputs_are_scanned_in_linear_time() {
        let started = std::time::Instant::now();
        for line in [
            "/*\"*/\"${\n",
            "\"${ '' \n",
            "x = /a\n",
            "x = \\/ =\\/\n",
            "a /b ",
            "repositories.a\n",
            "content({\n",
        ] {
            let content = line.repeat(100_000);
            for dsl in [Dsl::Groovy, Dsl::Kotlin] {
                crate::parser::parse_repository_content_restrictions(&content, dsl);
            }
        }
        assert!(
            started.elapsed() < std::time::Duration::from_mins(1),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn crafted_interpolations_neither_overflow_nor_rescan_the_file() {
        for content in ["\"${".repeat(200_000), "\"${\n".repeat(200_000)] {
            assert_eq!(
                MaskedSource::new(&content, Dsl::Kotlin)
                    .view()
                    .structure
                    .len(),
                content.len()
            );
        }
    }
}
