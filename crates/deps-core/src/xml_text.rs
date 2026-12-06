//! Accumulation of an XML element's text across the events a pull parser splits it into.
//!
//! A character or entity reference splits an element's text into several events (`13.0&#46;1`
//! arrives as `Text("13.0")`, a reference, `Text("1")`), so keeping only one fragment reads a
//! truncated value and a span covering only that fragment. [`ElementText`] merges the fragments,
//! decodes the references, and keeps a span that fails closed. It is shared by the XML
//! manifest parsers (`deps-maven`, `deps-nuget`) and deliberately free of any XML crate: a
//! caller passes the raw fragment slices and the reference names its own reader yields.

/// Builder for one XML element's text, fed between the element's opening and closing tag.
///
/// A character or entity reference splits the text into several fragments. One builder is
/// created per element, so text cannot leak into a sibling element, and [`close`](Self::close)
/// is the only way to obtain a value: an undecodable reference yields [`UndecodableText`]
/// instead of a corrupted [`FieldText`].
///
/// Under a reader that trims text nodes, whitespace around a reference is lost (`a &amp; b`
/// reads `a&b`); coordinates and versions carry none, so this never changes a package name.
///
/// # Examples
///
/// ```
/// use deps_core::xml_text::ElementText;
///
/// let content = "<v>13.0&#46;1</v>";
/// let mut text = ElementText::open();
/// text.push_fragment(content, &content[3..7], &content[3..7]);
/// text.push_reference("#46", 7, 12);
/// text.push_fragment(content, &content[12..13], &content[12..13]);
///
/// let field = text.close().unwrap().unwrap();
/// assert_eq!(field.value(), "13.0.1");
/// // The span covers the reference markup, so it never equals the decoded value.
/// assert_eq!(&content[field.span().0..field.span().1], "13.0&#46;1");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElementText {
    value: String,
    span: Option<(usize, usize)>,
    undecodable: bool,
}

impl ElementText {
    /// Starts the text of a newly opened element.
    #[must_use]
    pub fn open() -> Self {
        Self::default()
    }

    /// Adds a fragment; `raw` is its slice of `content`, `value` its decoded text.
    ///
    /// An empty `value` is ignored. `raw` must borrow from `content`; otherwise the span is
    /// `(0, 0)`.
    pub fn push_fragment(&mut self, content: &str, raw: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let (start, end) = content
            .substr_range(raw)
            .map_or_default(|range| (range.start, range.end));
        self.merge(start, end, value);
    }

    /// Adds the reference named `name` (the text between `&` and `;`, e.g. `amp` or `#46`)
    /// that spans `start..end`; one that cannot be decoded makes [`close`](Self::close) fail.
    pub fn push_reference(&mut self, name: &str, start: usize, end: usize) {
        let decoded = decode_reference(name);
        self.undecodable |= decoded.is_none();
        self.merge(start, end, decoded.as_deref().unwrap_or_default());
    }

    fn merge(&mut self, start: usize, end: usize, value: &str) {
        self.value.push_str(value);
        self.span = Some(self.span.map_or((start, end), |(first, _)| (first, end)));
    }

    /// Ends the element. `None` when no fragment or reference was pushed, `Err` when a
    /// reference could not be decoded, otherwise the concatenated text.
    #[must_use]
    pub fn close(self) -> Option<Result<FieldText, UndecodableText>> {
        let (start, end) = self.span?;
        Some(if self.undecodable {
            Err(UndecodableText { start, end })
        } else {
            Ok(FieldText {
                value: self.value,
                start,
                end,
            })
        })
    }
}

/// An element's decoded text, produced by [`ElementText::close`]; its value is always the
/// element's real text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldText {
    value: String,
    start: usize,
    end: usize,
}

impl FieldText {
    /// The decoded text.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Consumes the text, returning the decoded value.
    #[must_use]
    pub fn into_value(self) -> String {
        self.value
    }

    /// Byte span from the first fragment to the last one.
    ///
    /// With several fragments it covers markup, so it never matches [`value`](Self::value)
    /// and a literal-span gate refuses to edit it.
    #[must_use]
    pub const fn span(&self) -> (usize, usize) {
        (self.start, self.end)
    }
}

/// An element whose text held a reference that cannot be decoded, so it has no usable value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndecodableText {
    start: usize,
    end: usize,
}

impl UndecodableText {
    /// Byte span from the first fragment to the last one.
    #[must_use]
    pub const fn span(&self) -> (usize, usize) {
        (self.start, self.end)
    }
}

/// Decodes a character reference or predefined entity from its `name` (`#46`, `#x2E`, `amp`).
///
/// `None` for any other entity (a DTD-declared one cannot be resolved here) or a reference to a
/// character XML forbids.
///
/// # Examples
///
/// ```
/// use deps_core::xml_text::decode_reference;
///
/// assert_eq!(decode_reference("amp").as_deref(), Some("&"));
/// assert_eq!(decode_reference("#x2E").as_deref(), Some("."));
/// assert_eq!(decode_reference("nope"), None);
/// ```
#[must_use]
pub fn decode_reference(name: &str) -> Option<String> {
    if let Some(number) = name.strip_prefix('#') {
        // `parse` and `from_str_radix` accept a leading sign, which XML forbids.
        let (digits, radix) = match number.strip_prefix('x') {
            Some(hex) => (hex, 16),
            None => (number, 10),
        };
        if !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        let code = u32::from_str_radix(digits, radix).ok()?;
        return char::from_u32(code)
            .filter(|c| is_xml_char(*c))
            .map(String::from);
    }
    let predefined = match name {
        "lt" => "<",
        "gt" => ">",
        "amp" => "&",
        "apos" => "'",
        "quot" => "\"",
        _ => return None,
    };
    Some(predefined.to_owned())
}

/// Decodes every reference in `text` (`1&#46;2` becomes `1.2`).
///
/// `None` when a reference cannot be decoded (see [`decode_reference`]) or a `&` has no closing
/// `;`. Text without a `&` is returned unchanged.
///
/// # Examples
///
/// ```
/// use deps_core::xml_text::decode_references;
///
/// assert_eq!(decode_references("1&#46;2&#x2E;3").as_deref(), Some("1.2.3"));
/// assert_eq!(decode_references("1.2.3").as_deref(), Some("1.2.3"));
/// assert_eq!(decode_references("1&nope;2"), None);
/// ```
#[must_use]
pub fn decode_references(text: &str) -> Option<String> {
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        decoded.push_str(before);
        let (name, tail) = after.split_once(';')?;
        decoded.push_str(&decode_reference(name)?);
        rest = tail;
    }
    decoded.push_str(rest);
    Some(decoded)
}

/// The XML 1.0 `Char` production.
const fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_slice(text: &mut ElementText, content: &str, range: std::ops::Range<usize>) {
        let raw = content.get(range).expect("range on char boundaries");
        text.push_fragment(content, raw, raw);
    }

    #[test]
    fn decodes_predefined_entities() {
        for (name, expected) in [
            ("lt", "<"),
            ("gt", ">"),
            ("amp", "&"),
            ("apos", "'"),
            ("quot", "\""),
        ] {
            assert_eq!(decode_reference(name).as_deref(), Some(expected));
        }
    }

    #[test]
    fn decodes_numeric_references() {
        assert_eq!(decode_reference("#46").as_deref(), Some("."));
        assert_eq!(decode_reference("#x2e").as_deref(), Some("."));
        assert_eq!(decode_reference("#x1F600").as_deref(), Some("\u{1F600}"));
    }

    #[test]
    fn rejects_signed_numeric_references() {
        for name in ["#+46", "#x+2E", "#-46", "#x-2E"] {
            assert_eq!(decode_reference(name), None, "{name}");
        }
    }

    #[test]
    fn rejects_unknown_entities_and_invalid_characters() {
        for name in [
            "nope",
            "",
            "AMP",
            "#",
            "#x",
            "#xZZ",
            "#-1",
            "#0",
            "#1",
            "#xD800",
            "#x110000",
            "#99999999999",
        ] {
            assert_eq!(decode_reference(name), None, "{name}");
        }
    }

    #[test]
    fn merges_fragments_and_spans_the_markup() {
        let content = "13.0&#46;1";
        let mut text = ElementText::open();
        push_slice(&mut text, content, 0..4);
        text.push_reference("#46", 4, 9);
        push_slice(&mut text, content, 9..content.len());
        let field = text.close().unwrap().unwrap();
        assert_eq!(field.value(), "13.0.1");
        assert_eq!(field.span(), (0, 10));
    }

    #[test]
    fn cdata_fragment_decodes_to_its_raw_slice() {
        let content = "<![CDATA[1.2]]>&#46;3";
        let mut text = ElementText::open();
        push_slice(&mut text, content, 9..12);
        text.push_reference("#46", 15, 20);
        push_slice(&mut text, content, 20..content.len());
        assert_eq!(text.close().unwrap().unwrap().into_value(), "1.2.3");
    }

    #[test]
    fn garbage_entity_closes_as_undecodable() {
        let content = "1.&nope;2";
        let mut text = ElementText::open();
        push_slice(&mut text, content, 0..2);
        text.push_reference("nope", 2, 8);
        push_slice(&mut text, content, 8..9);
        let undecodable = text.close().unwrap().unwrap_err();
        assert_eq!(undecodable.span(), (0, 9));
    }

    #[test]
    fn leading_garbage_entity_still_closes_as_undecodable() {
        let mut text = ElementText::open();
        text.push_reference("nope", 0, 6);
        assert!(text.close().unwrap().is_err());
    }

    #[test]
    fn whitespace_inside_a_fragment_is_preserved() {
        let content = "a b&#46;c";
        let mut text = ElementText::open();
        push_slice(&mut text, content, 0..3);
        text.push_reference("#46", 3, 8);
        push_slice(&mut text, content, 8..9);
        let field = text.close().unwrap().unwrap();
        assert_eq!(field.value(), "a b.c");
        assert_eq!(field.span(), (0, 9));
    }

    #[test]
    fn empty_fragment_closes_as_none() {
        let mut text = ElementText::open();
        text.push_fragment("x", "", "");
        assert!(text.close().is_none());
    }

    #[test]
    fn untouched_builder_closes_as_none() {
        assert!(ElementText::open().close().is_none());
    }

    #[test]
    fn sibling_builders_do_not_share_text() {
        let content = "<a>13.0</a><b>12.0</b>";
        let mut first = ElementText::open();
        push_slice(&mut first, content, 3..7);
        let mut second = ElementText::open();
        push_slice(&mut second, content, 14..18);
        assert_eq!(first.close().unwrap().unwrap().value(), "13.0");
        let field = second.close().unwrap().unwrap();
        assert_eq!(field.value(), "12.0");
        assert_eq!(field.span(), (14, 18));
    }
}
