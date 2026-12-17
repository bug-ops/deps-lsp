//! Markdown link and image syntax: images become their alt text, links that are not plain
//! `https` become their text. Code spans and fenced blocks are not rendered as links and are
//! left alone.

use std::collections::HashMap;

use super::RemovedContent;
use crate::library_docs::PublisherLink;

/// An opening or closing code fence: its character and length.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
pub(crate) fn fence(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let c = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let len = trimmed.chars().take_while(|&next| next == c).count();
    let info = &trimmed[len..];
    (len >= 3 && !(c == '`' && info.contains('`'))).then_some((c, len))
}

pub(super) fn filter_links(text: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(text.len());
    let mut open: Option<(char, usize)> = None;
    let mut prose = String::new();
    for line in text.split_inclusive('\n') {
        let found = fence(line);
        if let Some((c, len)) = open {
            if found.is_some_and(|(next, n)| next == c && n >= len) {
                open = None;
            }
            out.push_str(line);
        } else if found.is_some() {
            out.push_str(&filter_prose(&prose, removed));
            prose.clear();
            open = found;
            out.push_str(line);
        } else if let Some(definition) = reference_definition(line) {
            out.push_str(&filter_prose(&prose, removed));
            prose.clear();
            let (label, url) = definition;
            match PublisherLink::parse(url) {
                Some(link) => {
                    out.push_str(label);
                    out.push(' ');
                    out.push_str(link.as_str());
                    out.push('\n');
                }
                None => removed.links += 1,
            }
        } else {
            prose.push_str(line);
        }
    }
    out.push_str(&filter_prose(&prose, removed));
    out
}

/// `[label]:` and the target of a link reference definition.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn reference_definition(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 || !trimmed.starts_with('[') || trimmed.starts_with("[^") {
        return None;
    }
    let end = trimmed.find("]:")?;
    let target = trimmed[end + 2..].split_whitespace().next()?;
    let target = target.trim_start_matches('<').trim_end_matches('>');
    Some((&trimmed[..end + 2], target))
}

/// Positions of the matching closer of every `[` or `(`, and the ranges of code spans.
fn pairs(text: &str) -> (HashMap<usize, usize>, HashMap<usize, usize>) {
    let bytes = text.as_bytes();
    let mut code = HashMap::new();
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes.get(at) == Some(&b'`') {
            let len = bytes.iter().skip(at).take_while(|&&b| b == b'`').count();
            runs.push((at, len));
            at += len;
        } else {
            at += 1;
        }
    }
    let mut newlines = text.match_indices('\n').map(|(i, _)| i).peekable();
    let mut line_of = Vec::with_capacity(runs.len());
    let mut line = 0;
    for &(start, _) in &runs {
        while newlines.next_if(|&n| n < start).is_some() {
            line += 1;
        }
        line_of.push(line);
    }
    // Next run of the same length on the same line, found right to left.
    let mut later: HashMap<(usize, usize), usize> = HashMap::new();
    let mut closer = vec![None; runs.len()];
    for (i, (&(_, len), &line)) in runs.iter().zip(&line_of).enumerate().rev() {
        if let Some(slot) = closer.get_mut(i) {
            *slot = later.insert((line, len), i);
        }
    }
    let mut i = 0;
    while let Some(&(start, _)) = runs.get(i) {
        match closer.get(i).copied().flatten() {
            Some(j) => {
                if let Some(&(close, len)) = runs.get(j) {
                    code.insert(start, close + len);
                }
                i = j + 1;
            }
            None => i += 1,
        }
    }

    let mut matched = HashMap::new();
    let (mut brackets, mut parens) = (Vec::new(), Vec::new());
    let mut at = 0;
    while at < bytes.len() {
        if let Some(&end) = code.get(&at) {
            at = end;
            continue;
        }
        match bytes.get(at) {
            Some(b'\\') => at += 1,
            Some(b'[') => brackets.push(at),
            Some(b'(') => parens.push(at),
            Some(b']') => {
                if let Some(open) = brackets.pop() {
                    matched.insert(open, at);
                }
            }
            Some(b')') => {
                if let Some(open) = parens.pop() {
                    matched.insert(open, at);
                }
            }
            _ => {}
        }
        at += 1;
    }
    (matched, code)
}

#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn filter_prose(text: &str, removed: &mut RemovedContent) -> String {
    if !text.contains('[') {
        return text.to_string();
    }
    let (matched, code) = pairs(text);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    // At the closing bracket of a rewritten construct: what to write and where to resume.
    let mut pending: HashMap<usize, (String, usize)> = HashMap::new();
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        if let Some(&end) = code.get(&at) {
            at = end;
            continue;
        }
        if let Some((replacement, resume)) = pending.remove(&at) {
            out.push_str(&text[copied..at]);
            out.push_str(&replacement);
            copied = resume;
            at = resume;
            continue;
        }
        let image = bytes.get(at..).is_some_and(|rest| rest.starts_with(b"!["));
        let open = at + usize::from(image);
        let close = (bytes.get(open) == Some(&b'['))
            .then(|| matched.get(&open).copied())
            .flatten();
        let Some(close) = close else {
            at += 1;
            continue;
        };
        let after = close + 1;
        let target_end = matched.get(&after).copied();
        match (bytes.get(after), target_end) {
            (Some(b'('), Some(end)) => {
                let target = text[after + 1..end].split_whitespace().next().unwrap_or("");
                let target = target.trim_start_matches('<').trim_end_matches('>');
                let link = PublisherLink::parse(target).filter(|_| !image);
                out.push_str(&text[copied..at]);
                copied = open + 1;
                if let Some(link) = link {
                    out.push('[');
                    pending.insert(close, (format!("]({})", link.as_str()), end + 1));
                } else {
                    removed.images += usize::from(image);
                    removed.links += usize::from(!image);
                    pending.insert(close, (String::new(), end + 1));
                }
            }
            (next, _) if image => {
                let resume = match (next, target_end) {
                    _ if next == Some(&b'[') => matched.get(&after).map_or(after, |end| end + 1),
                    _ => after,
                };
                out.push_str(&text[copied..at]);
                copied = open + 1;
                removed.images += 1;
                pending.insert(close, (String::new(), resume));
            }
            _ => {}
        }
        at = open + 1;
    }
    out.push_str(&text[copied..]);
    out
}
