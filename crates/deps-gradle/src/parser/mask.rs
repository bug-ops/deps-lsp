//! Byte-offset-preserving views of a Groovy/Kotlin build script, so that block and keyword
//! scanning never reads the inside of a comment or a string literal.

use crate::parser::notation::{Dsl, is_name_byte, string_end};
use std::ops::Range;

/// A build script with comments blanked, in two variants of the same byte length.
#[derive(Debug)]
pub(super) struct MaskedSource {
    code: String,
    structure: String,
}

/// A borrowed, equally sliced pair of [`MaskedSource`] variants.
#[derive(Debug, Clone, Copy)]
pub(super) struct Masked<'a> {
    /// Comments blanked, string literals intact: for reading values.
    pub(super) code: &'a str,
    /// Comments and string contents blanked: for matching braces and keywords.
    pub(super) structure: &'a str,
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

/// Index of the `/` closing the slashy string opened at `open`, on the same line.
fn slashy_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    loop {
        match bytes.get(i)? {
            b'\n' => return None,
            b'\\' if bytes.get(i + 1) == Some(&b'/') => i += 2,
            b'/' => return Some(i),
            _ => i += 1,
        }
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
    pub(super) fn new(content: &str, dsl: Dsl) -> Self {
        let bytes = content.as_bytes();
        let mut code = bytes.to_vec();
        let mut structure = bytes.to_vec();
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
                (close + 3).min(bytes.len())
            } else if matches!(byte, b'"' | b'\'') {
                string_end(bytes, i, bytes.len()).map_or_else(
                    || find_or_end(bytes, i, b"\n"),
                    |close| {
                        blank(&mut structure, i + 1..close);
                        close + 1
                    },
                )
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
                && can_start_slashy(&code, i)
                && let Some(close) = slashy_end(bytes, i)
            {
                blank(&mut code, i + 1..close);
                blank(&mut structure, i + 1..close);
                close + 1
            } else {
                i + 1
            };
        }
        // Only whole characters between ASCII delimiters are blanked, so both stay UTF-8.
        Self {
            code: String::from_utf8_lossy(&code).into_owned(),
            structure: String::from_utf8_lossy(&structure).into_owned(),
        }
    }

    /// Borrows both views.
    pub(super) fn view(&self) -> Masked<'_> {
        Masked {
            code: &self.code,
            structure: &self.structure,
        }
    }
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
