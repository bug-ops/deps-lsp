//! Accumulation of an XML element's text across the events a pull parser splits it into.
//!
//! A character or entity reference splits an element's text into several events (`13.0&#46;1`
//! arrives as `Text("13.0")`, a reference, `Text("1")`), so keeping only one fragment reads a
//! truncated value and a span covering only that fragment. [`FieldText`] merges the fragments,
//! decodes the references, and keeps a span that fails closed. It is shared by the XML
//! manifest parsers (`deps-maven`, `deps-nuget`) and deliberately free of any XML crate: a
//! caller passes the raw fragment slices and the reference names its own reader yields.

/// An element's text, accumulated over its text, `CDATA` and reference fragments.
///
/// Under a reader that trims text nodes, whitespace around a reference is lost (`a &amp; b`
/// reads `a&b`); coordinates and versions carry none, so this never changes a package name.
///
/// # Examples
///
/// ```
/// use deps_core::xml_text::FieldText;
///
/// let content = "<v>13.0&#46;1</v>";
/// let mut slot = None;
/// FieldText::append(&mut slot, content, &content[3..7], &content[3..7]);
/// FieldText::append_reference(&mut slot, "#46", 7, 12);
/// FieldText::append(&mut slot, content, &content[12..13], &content[12..13]);
///
/// let text = slot.unwrap();
/// assert_eq!(text.value(), "13.0.1");
/// // The span covers the reference markup, so it never equals the decoded value.
/// assert_eq!(&content[text.span().0..text.span().1], "13.0&#46;1");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldText {
    value: String,
    start: usize,
    end: usize,
    poisoned: bool,
}

impl FieldText {
    /// Appends a fragment into `slot`; `raw` is its slice of `content`, `value` its decoded text.
    ///
    /// An empty `value` is ignored. `raw` must borrow from `content`; otherwise the span is
    /// `(0, 0)`.
    pub fn append(slot: &mut Option<Self>, content: &str, raw: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let (start, end) = content
            .substr_range(raw)
            .map_or_default(|range| (range.start, range.end));
        Self::merge(slot, start, end, value);
    }

    /// Appends the reference named `name` (the text between `&` and `;`, e.g. `amp` or `#46`)
    /// that spans `start..end`; one that cannot be decoded poisons the text.
    pub fn append_reference(slot: &mut Option<Self>, name: &str, start: usize, end: usize) {
        let decoded = decode_reference(name);
        Self::merge(slot, start, end, decoded.as_deref().unwrap_or_default());
        if let Some(text) = slot
            && decoded.is_none()
        {
            text.poisoned = true;
        }
    }

    fn merge(slot: &mut Option<Self>, start: usize, end: usize, value: &str) {
        match slot {
            Some(text) => {
                text.value.push_str(value);
                text.end = end;
            }
            None => {
                *slot = Some(Self {
                    value: value.to_owned(),
                    start,
                    end,
                    poisoned: false,
                });
            }
        }
    }

    /// The decoded text. Meaningless when [`is_poisoned`](Self::is_poisoned).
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

    /// Whether a reference could not be decoded, so the value is not the element's text.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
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

/// The XML 1.0 `Char` production.
const fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_slice(slot: &mut Option<FieldText>, content: &str, range: std::ops::Range<usize>) {
        let raw = content.get(range).expect("range on char boundaries");
        FieldText::append(slot, content, raw, raw);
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
        let mut slot = None;
        append_slice(&mut slot, content, 0..4);
        FieldText::append_reference(&mut slot, "#46", 4, 9);
        append_slice(&mut slot, content, 9..content.len());
        let text = slot.unwrap();
        assert_eq!(text.value(), "13.0.1");
        assert_eq!(text.span(), (0, 10));
        assert!(!text.is_poisoned());
    }

    #[test]
    fn cdata_fragment_decodes_to_its_raw_slice() {
        let content = "<![CDATA[1.2]]>&#46;3";
        let mut slot = None;
        append_slice(&mut slot, content, 9..12);
        FieldText::append_reference(&mut slot, "#46", 15, 20);
        append_slice(&mut slot, content, 20..content.len());
        assert_eq!(slot.unwrap().into_value(), "1.2.3");
    }

    #[test]
    fn garbage_entity_poisons_the_text() {
        let mut slot = None;
        FieldText::append(&mut slot, "1.&nope;2", "1.", "1.");
        FieldText::append_reference(&mut slot, "nope", 2, 8);
        FieldText::append(&mut slot, "1.&nope;2", "2", "2");
        assert!(slot.unwrap().is_poisoned());
    }

    #[test]
    fn leading_garbage_entity_still_poisons() {
        let mut slot = None;
        FieldText::append_reference(&mut slot, "nope", 0, 6);
        assert!(slot.unwrap().is_poisoned());
    }

    #[test]
    fn whitespace_inside_a_fragment_is_preserved() {
        let content = "a b&#46;c";
        let mut slot = None;
        append_slice(&mut slot, content, 0..3);
        FieldText::append_reference(&mut slot, "#46", 3, 8);
        append_slice(&mut slot, content, 8..9);
        let text = slot.unwrap();
        assert_eq!(text.value(), "a b.c");
        assert_eq!(text.span(), (0, 9));
    }

    #[test]
    fn empty_fragment_is_ignored() {
        let mut slot = None;
        FieldText::append(&mut slot, "x", "", "");
        assert!(slot.is_none());
    }
}
