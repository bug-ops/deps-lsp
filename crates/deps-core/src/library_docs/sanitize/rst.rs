//! reStructuredText: comments, image and raw directives and unsafe link targets are removed.

use super::RemovedContent;
use crate::library_docs::PublisherLink;

/// How far back an inline link's opening backquote and `<` are looked for.
const MAX_INLINE_LINK_BYTES: usize = 2048;

pub(super) fn filter(text: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(text.len());
    // Indentation of the marker whose block is being dropped.
    let mut dropping: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let body = line.trim_start();
        let indent = line.len() - body.len();
        if let Some(marker) = dropping {
            if body.is_empty() || indent > marker {
                continue;
            }
            dropping = None;
        }
        let anonymous = body.strip_prefix("__ ");
        let explicit = body
            .strip_prefix("..")
            .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
        let keep = match (anonymous, explicit) {
            (Some(url), _) => {
                let safe = PublisherLink::parse(url).is_some();
                removed.links += usize::from(!safe);
                safe
            }
            (None, Some(rest)) => keeps_markup(rest.trim(), removed),
            (None, None) => true,
        };
        if keep {
            out.push_str(line);
        } else {
            dropping = Some(indent);
        }
    }
    inline_links(&out, removed)
}

/// Whether an explicit markup block (`.. …`) stays.
fn keeps_markup(rest: &str, removed: &mut RemovedContent) -> bool {
    if let Some(target) = rest.strip_prefix('_') {
        let url = target
            .strip_prefix('`')
            .and_then(|quoted| quoted.split_once("`:"))
            .or_else(|| target.split_once(": "))
            .map(|(_, url)| url.trim());
        let safe = url.is_some_and(|url| PublisherLink::parse(url).is_some());
        removed.links += usize::from(!safe);
        return safe;
    }
    if rest.starts_with('[') {
        return true;
    }
    let substitution = rest
        .strip_prefix('|')
        .and_then(|named| named.split_once('|'))
        .map(|(_, directive)| directive.trim_start());
    let directive = substitution.unwrap_or(rest);
    let name = directive
        .split_once("::")
        .map(|(name, _)| name)
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_:".contains(c))
        });
    let name = name.map(str::to_ascii_lowercase);
    match name.as_deref() {
        Some("image" | "figure") => {
            removed.images += 1;
            false
        }
        // `csv-table` can read its rows from a URL.
        Some("raw" | "csv-table" | "include") => {
            removed.elements += 1;
            false
        }
        Some(_) => true,
        None => {
            removed.comments += 1;
            false
        }
    }
}

/// `` `text <url>`_ `` keeps its link only when the URL is plain `https`.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn inline_links(text: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (end, _) in text.match_indices(">`_") {
        if end < copied {
            continue;
        }
        let from = text
            .floor_char_boundary(end.saturating_sub(MAX_INLINE_LINK_BYTES))
            .max(copied);
        let window = &text[from..end];
        let Some(angle) = window.rfind('<') else {
            continue;
        };
        let Some(quote) = window[..angle].rfind('`') else {
            continue;
        };
        if PublisherLink::parse(&window[angle + 1..]).is_some() {
            continue;
        }
        out.push_str(&text[copied..from + quote]);
        out.push_str(window[quote + 1..angle].trim_end());
        copied = end + 3;
        copied += usize::from(text[copied..].starts_with('_'));
        removed.links += 1;
    }
    out.push_str(&text[copied..]);
    out
}
