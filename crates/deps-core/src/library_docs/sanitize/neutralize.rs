//! The structural guarantee behind the filters: whatever they left, in code or out of it, no
//! text comes out that a Markdown or HTML renderer would load on its own.
//!
//! No code span, fence or HTML block is recognised here, so none can be faked. A construct is
//! defused by one inserted space, which keeps generics such as `Vec<String>` as written.

use super::{RemovedContent, html};
use crate::library_docs::PublisherLink;

/// Defuses every live tag, comment, image and non-`https` link target in `text`.
pub(super) fn neutralize(text: &str, removed: &mut RemovedContent) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let lower = bytes.to_ascii_lowercase();
    let mut next_equals = Cursor::new(bytes, b"=");
    let mut next_hidden = Cursor::new(&lower, b"hidden");
    let mut next_close = Cursor::new(bytes, b">");
    for (at, &byte) in bytes.iter().enumerate() {
        let after = bytes.get(at + 1..).unwrap_or_default();
        let count = match byte {
            b'<' if other_autolink(text.get(at..).unwrap_or_default()) => &mut removed.links,
            b'<' => match tag(after) {
                Some(Tag::Comment) => &mut removed.comments,
                Some(Tag::Active) => &mut removed.elements,
                // Attributes count whether or not the tag is ever closed: a Markdown HTML
                // block passes it on, and a later `>` of the page closes it.
                Some(Tag::Inert) => {
                    let close = next_close.after(at).unwrap_or(bytes.len());
                    let attribute = |next: Option<usize>| next.is_some_and(|i| i < close);
                    if !attribute(next_equals.after(at)) && !attribute(next_hidden.after(at)) {
                        continue;
                    }
                    &mut removed.elements
                }
                None => continue,
            },
            b'!' if after.first() == Some(&b'[') => &mut removed.images,
            b']' => match after.split_first() {
                Some((b'(', target)) if !safe_target(target) => &mut removed.links,
                // A definition renders as nothing (the Markdown comment idiom), so none stays
                // one; only an unsafe target counts as removed.
                Some((b':', target)) if safe_target(target) => {
                    out.push_str(text.get(copied..=at).unwrap_or_default());
                    out.push(' ');
                    copied = at + 1;
                    continue;
                }
                Some((b':', _)) => &mut removed.links,
                _ => continue,
            },
            _ => continue,
        };
        *count += 1;
        out.push_str(text.get(copied..=at).unwrap_or_default());
        out.push(' ');
        copied = at + 1;
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    out
}

/// Whether an autolink that is not plain `https` starts `text`.
fn other_autolink(text: &str) -> bool {
    html::autolink(text).is_some_and(|(url, _)| PublisherLink::parse(url).is_none())
}

/// What a `<` starts.
enum Tag {
    /// A comment, declaration, processing instruction or bogus end tag.
    Comment,
    /// An element that loads or runs something, or a non-`https` autolink.
    Active,
    /// A tag that does nothing unless it has attributes.
    Inert,
}

fn tag(after: &[u8]) -> Option<Tag> {
    let (closing, name_at) = match after.first()? {
        b'!' | b'?' => return Some(Tag::Comment),
        b'/' => (true, 1),
        _ => (false, 0),
    };
    let rest = after.get(name_at..).unwrap_or_default();
    if !rest.first().is_some_and(u8::is_ascii_alphabetic) {
        return closing.then_some(Tag::Comment);
    }
    let end = rest
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.')))
        .unwrap_or(rest.len());
    let name = rest.get(..end).unwrap_or_default();
    let autolink = rest.get(end) == Some(&b':')
        && rest
            .get(end + 1)
            .is_some_and(|b| !(b.is_ascii_whitespace() || matches!(b, b':' | b'>')));
    let active =
        html::is_active_element(name) || (autolink && !name.eq_ignore_ascii_case(b"https"));
    Some(if active { Tag::Active } else { Tag::Inert })
}

/// Whether the target after `](` or `]:` is `https`, or has no scheme or host of its own.
fn safe_target(after: &[u8]) -> bool {
    let start = after
        .iter()
        .position(|b| !(b.is_ascii_whitespace() || matches!(b, b'<' | b'>')))
        .unwrap_or(after.len());
    let target = after.get(start..).unwrap_or_default();
    if target
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"https://"))
    {
        return true;
    }
    let end = target
        .iter()
        .position(|b| b.is_ascii_whitespace() || matches!(b, b')' | b']' | b'<'))
        .unwrap_or(target.len());
    let target = target.get(..end).unwrap_or_default();
    !target.starts_with(b"//") && !target.iter().any(|b| matches!(b, b':' | b'&' | b'\\'))
}

/// The next occurrence of one needle, found once however often it is asked for.
struct Cursor<'a> {
    bytes: &'a [u8],
    needle: &'static [u8],
    found: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8], needle: &'static [u8]) -> Self {
        Self {
            bytes,
            needle,
            found: 0,
        }
    }

    /// The first position after `at`; `at` must not decrease between calls.
    fn after(&mut self, at: usize) -> Option<usize> {
        if self.found <= at {
            self.found = self
                .bytes
                .get(at + 1..)
                .unwrap_or_default()
                .windows(self.needle.len())
                .position(|window| window == self.needle)
                .map_or(self.bytes.len(), |offset| at + 1 + offset);
        }
        (self.found < self.bytes.len()).then_some(self.found)
    }
}
