//! Byte-offset-preserving views of a Groovy/Kotlin build script, so that block and keyword
//! scanning never reads the inside of a comment or a string literal.

use crate::parser::notation::string_end;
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

impl MaskedSource {
    /// Masks `content`. Strings follow [`string_end`], so a Kotlin `"${f("//")}"` template stays
    /// one string; an unterminated quote leaves the rest of its line untouched.
    pub(super) fn new(content: &str) -> Self {
        let bytes = content.as_bytes();
        let mut code = bytes.to_vec();
        let mut structure = bytes.to_vec();
        let mut i = 0;
        while let Some(&byte) = bytes.get(i) {
            let rest = bytes.get(i..).unwrap_or_default();
            i = if rest.starts_with(b"//") || rest.starts_with(b"/*") {
                let end = if rest.starts_with(b"//") {
                    find_or_end(bytes, i + 2, b"\n")
                } else {
                    (find_or_end(bytes, i + 2, b"*/") + 2).min(bytes.len())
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
        let masked = MaskedSource::new(content);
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
        let structure = MaskedSource::new(triple);
        assert_eq!(structure.view().structure.matches(['{', '}']).count(), 1);
    }

    #[test]
    fn crafted_escaped_newlines_do_not_rescan_the_file() {
        for content in ["\\'\\\n".repeat(200_000), "\\\"\\\n".repeat(200_000)] {
            assert_eq!(
                MaskedSource::new(&content).view().structure.len(),
                content.len()
            );
        }
    }

    #[test]
    fn crafted_interpolations_neither_overflow_nor_rescan_the_file() {
        for content in ["\"${".repeat(200_000), "\"${\n".repeat(200_000)] {
            assert_eq!(
                MaskedSource::new(&content).view().structure.len(),
                content.len()
            );
        }
    }
}
