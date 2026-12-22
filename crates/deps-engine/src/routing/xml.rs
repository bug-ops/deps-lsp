//! A strict reading of XML configuration: what cannot be read faithfully is refused.

use deps_core::xml_text::decode_reference;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Most elements open at once.
const MAX_DEPTH: usize = 128;

/// One element, by its local name.
#[derive(Debug, Default)]
pub(super) struct Element {
    pub(super) name: String,
    attributes: Vec<(String, String)>,
    text: String,
    pub(super) children: Vec<Self>,
}

impl Element {
    /// The element's own text, comments and markup excluded.
    pub(super) fn text(&self) -> &str {
        self.text.trim()
    }

    /// The value of attribute `name`, whatever its case.
    #[cfg_attr(
        not(any(feature = "nuget", test)),
        expect(dead_code, reason = "only the MSBuild reader looks at attributes")
    )]
    pub(super) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The first child called `name`.
    pub(super) fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.name == name)
    }

    /// The child called `name`, `None` when there is none or more than one.
    pub(super) fn only(&self, name: &str) -> Option<&Self> {
        let mut named = self.children.iter().filter(|child| child.name == name);
        named.next().filter(|_| named.next().is_none())
    }

    /// Every element below this one.
    pub(super) fn descendants(&self) -> impl Iterator<Item = &Self> {
        let mut pending: Vec<&Self> = self.children.iter().collect();
        std::iter::from_fn(move || {
            let next = pending.pop()?;
            pending.extend(&next.children);
            Some(next)
        })
    }
}

/// An unnamed element holding the top-level elements of `content`; `None` when it is malformed,
/// declares a DTD, holds an unknown entity or nests too deep.
pub(super) fn parse(content: &str) -> Option<Element> {
    let mut reader = Reader::from_str(content);
    let mut open = vec![Element::default()];
    loop {
        match reader.read_event().ok()? {
            Event::Start(start) => {
                if open.len() > MAX_DEPTH {
                    return None;
                }
                open.push(element(&start)?);
            }
            Event::Empty(start) => {
                let empty = element(&start)?;
                open.last_mut()?.children.push(empty);
            }
            Event::End(_) => {
                let closed = open.pop()?;
                open.last_mut()?.children.push(closed);
            }
            Event::Text(text) => open.last_mut()?.text.push_str(&text),
            Event::CData(data) => open.last_mut()?.text.push_str(&data),
            Event::GeneralRef(name) => {
                let decoded = decode_reference(name.as_ref())?;
                open.last_mut()?.text.push_str(&decoded);
            }
            Event::DocType(_) => return None,
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
            Event::Eof => break,
        }
    }
    (open.len() == 1).then(|| open.pop()).flatten()
}

fn element(start: &BytesStart<'_>) -> Option<Element> {
    let attributes = start
        .attributes()
        .map(|attribute| {
            let attribute = attribute.ok()?;
            let value = quick_xml::escape::unescape(&attribute.value).ok()?;
            Some((
                attribute.key.local_name().as_ref().to_string(),
                value.into_owned(),
            ))
        })
        .collect::<Option<_>>()?;
    Some(Element {
        name: start.local_name().as_ref().to_string(),
        attributes,
        ..Element::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_that_cannot_be_read_is_refused() {
        for content in [
            "<!-- open",
            "<a><b></a></b>",
            "<a>",
            "</a>",
            "<!DOCTYPE a><a/>",
            "<a>&corp;</a>",
            "<a x=1/>",
        ] {
            assert!(parse(content).is_none(), "{content}");
        }
        assert!(parse(&"<a>".repeat(MAX_DEPTH + 2)).is_none());
    }

    #[test]
    fn text_is_read_without_comments_and_with_references() {
        let document = parse("<a k='&amp;'><!-- x -->1&#46;<![CDATA[2]]></a>").unwrap();
        let a = document.child("a").unwrap();

        assert_eq!(a.text(), "1.2");
        assert_eq!(a.attribute("K"), Some("&"));
    }
}
