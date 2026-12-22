//! The structural guarantee behind the filters: whatever they left, in code or out of it, no
//! text comes out that a Markdown or HTML renderer would load on its own.
//!
//! No code span, fence or HTML block is recognised here, so none can be faked, and no tag end
//! is looked for: every `<` that can start a tag is separated from what follows by one space,
//! generics included. Nothing is deleted.

use super::{RemovedContent, html};
use crate::library_docs::PublisherLink;

/// Defuses every tag, comment, image and unsafe link target in `text`.
pub(super) fn neutralize(text: &str, removed: &mut RemovedContent) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (at, &byte) in bytes.iter().enumerate() {
        let after = bytes.get(at + 1..).unwrap_or_default();
        // What the space counts as; a tag that does nothing by itself is not counted.
        let count = match byte {
            b'<' => match after.first() {
                Some(b'!' | b'?') => Some(&mut removed.comments),
                Some(&next) if next == b'/' || next.is_ascii_alphabetic() => {
                    if other_autolink(text.get(at..).unwrap_or_default()) {
                        Some(&mut removed.links)
                    } else {
                        element(after, removed)
                    }
                }
                _ => continue,
            },
            b'!' if after.first() == Some(&b'[') => Some(&mut removed.images),
            b']' => match after.split_first() {
                Some((b'(', target)) if !safe_target(target) => Some(&mut removed.links),
                // A definition renders as nothing (the Markdown comment idiom), so none stays
                // one; only an unsafe target counts as removed.
                Some((b':', target)) => (!safe_target(target)).then_some(&mut removed.links),
                _ => continue,
            },
            _ => continue,
        };
        if let Some(count) = count {
            *count += 1;
        }
        out.push_str(text.get(copied..=at).unwrap_or_default());
        out.push(' ');
        copied = at + 1;
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    // Over the result, so a URL that a space above has set free is split too.
    split_credentials(out, removed)
}

/// Splits every bare URL before the `@` or entity of its authority, so that a renderer which
/// links plain text makes no link with embedded credentials (NFR-SEC-006).
fn split_credentials(text: String, removed: &mut RemovedContent) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    // Where the authority of the URL being read starts.
    let mut authority = None;
    for (at, &byte) in bytes.iter().enumerate() {
        if authority.is_some_and(|start| at >= start) {
            if byte.is_ascii_whitespace() || matches!(byte, b'/' | b'?' | b'#' | b'<') {
                authority = None;
            } else if matches!(byte, b'@' | b'&') {
                out.push_str(text.get(copied..at).unwrap_or_default());
                out.push(' ');
                copied = at;
                removed.links += 1;
                authority = None;
            }
        }
        let (before, after) = bytes.split_at(at);
        if let Some(length) = url_prefix(before, after) {
            authority = Some(at + length);
        }
    }
    if copied == 0 {
        return text;
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    out
}

/// The length of what stands between `after`'s start and the authority, when a URL that plain
/// text is linked by (`http://`, `https://`, `ftp://`, `www.`) passes here.
fn url_prefix(before: &[u8], after: &[u8]) -> Option<usize> {
    let ends_with = |scheme: &[u8]| {
        before
            .len()
            .checked_sub(scheme.len())
            .and_then(|start| before.get(start..))
            .is_some_and(|end| end.eq_ignore_ascii_case(scheme))
    };
    if after.starts_with(b"://") {
        return [&b"http"[..], b"https", b"ftp"]
            .into_iter()
            .any(ends_with)
            .then_some(3);
    }
    let www = after
        .get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case(b"www."));
    let standalone = before
        .last()
        .is_none_or(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/')));
    (www && standalone).then_some(4)
}

/// The counter of the element or end tag starting `after` a `<`, when it is worth reporting.
fn element<'a>(after: &[u8], removed: &'a mut RemovedContent) -> Option<&'a mut usize> {
    let rest = after.strip_prefix(b"/").unwrap_or(after);
    if !rest.first().is_some_and(u8::is_ascii_alphabetic) {
        return Some(&mut removed.comments);
    }
    let end = rest
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || *b == b'-'))
        .unwrap_or(rest.len());
    html::is_active_element(rest.get(..end).unwrap_or_default()).then_some(&mut removed.elements)
}

/// Whether an autolink that is not plain `https` starts `text`.
fn other_autolink(text: &str) -> bool {
    html::autolink(text).is_some_and(|(url, _)| PublisherLink::parse(url).is_none())
}

/// Whether the target after `](` or `]:` is a plain `https` link without credentials, or has no
/// scheme or host of its own.
fn safe_target(after: &[u8]) -> bool {
    // Line breaks and blockquote markers may stand before the destination.
    let start = after
        .iter()
        .position(|b| !(b.is_ascii_whitespace() || *b == b'>'))
        .unwrap_or(after.len());
    let target = after.get(start..).unwrap_or_default();
    let (angled, target) = target
        .strip_prefix(b"<")
        .map_or((false, target), |rest| (true, rest));
    if target
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"https://"))
    {
        return plain_https(target, angled);
    }
    let end = target
        .iter()
        .position(|b| b.is_ascii_whitespace() || matches!(b, b')' | b']' | b'<'))
        .unwrap_or(target.len());
    let target = target.get(..end).unwrap_or_default();
    !target.starts_with(b"//") && !target.iter().any(|b| matches!(b, b':' | b'&' | b'\\'))
}

/// Whether the destination at the start of `target`, read as far as Markdown would, is a
/// [`PublisherLink`].
fn plain_https(target: &[u8], angled: bool) -> bool {
    let mut depth = 0_usize;
    // Past the link limit the answer is no anyway.
    let end = target.iter().take(MAX_TARGET_BYTES).position(|&b| {
        if angled {
            return matches!(b, b'>' | b'<' | b'\n');
        }
        match b {
            b'(' => depth += 1,
            b')' if depth == 0 => return true,
            b')' => depth -= 1,
            _ => return b.is_ascii_whitespace() || b == b'<',
        }
        false
    });
    let destination = target
        .get(..end.unwrap_or(target.len()))
        .unwrap_or_default();
    // An escape or an entity in the authority can spell an `@` the URL parser does not see.
    let authority = destination
        .get(8..)
        .unwrap_or_default()
        .split(|b| matches!(b, b'/' | b'?' | b'#'))
        .next()
        .unwrap_or_default();
    !authority.iter().any(|b| matches!(b, b'\\' | b'&'))
        && str::from_utf8(destination).is_ok_and(|url| PublisherLink::parse(url).is_some())
}

/// Longer than any link [`PublisherLink::parse`] accepts.
const MAX_TARGET_BYTES: usize = 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_is_safe_only_as_a_plain_link_or_a_relative_one() {
        for safe in [
            "https://ok.example/a?b=1&c=2)",
            "<https://ok.example/a b>)",
            "#section)",
        ] {
            assert!(safe_target(safe.as_bytes()), "{safe}");
        }
        for unsafe_target in [
            "https://u:p@evil.example/p)",
            "\n> <https://u@evil.example/p>)",
            "https://u(y)@evil.example/p)",
            "https://github.com\\@evil.example/p)",
            "https://github.com&#64;evil.example/p)",
            "//evil.example)",
            "javascript:alert(1))",
        ] {
            assert!(!safe_target(unsafe_target.as_bytes()), "{unsafe_target}");
        }
    }
}
