//! Markdown link and image syntax: images become their alt text, links that are not plain
//! `https` become their text. Links in code are left alone; images are removed there too.

use std::collections::HashMap;
use std::ops::Range;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Prose,
    /// Of a fenced block, its fences included.
    Fenced,
    Indented,
}

/// The lines of `text`, each with the code block it belongs to.
fn code_lines(text: &str) -> impl Iterator<Item = (&str, Line)> {
    let mut open: Option<(char, usize)> = None;
    text.split_inclusive('\n').map(move |line| {
        let quoted = line.trim_start_matches([' ', '>']);
        let found = fence(quoted);
        let kind = if let Some((c, len)) = open {
            if found.is_some_and(|(next, n)| next == c && n >= len) {
                open = None;
            }
            Line::Fenced
        } else {
            open = found;
            if found.is_some() {
                Line::Fenced
            } else if line.starts_with('\t') || line.starts_with("   ") {
                Line::Indented
            } else {
                Line::Prose
            }
        };
        (line, kind)
    })
}

/// Elements a line may open an HTML block with, to end at a blank line (`CommonMark` type 6).
const BLOCK_NAMES: &[&str] = &[
    "address",
    "article",
    "aside",
    "base",
    "basefont",
    "blockquote",
    "body",
    "caption",
    "center",
    "col",
    "colgroup",
    "dd",
    "details",
    "dialog",
    "dir",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "iframe",
    "legend",
    "li",
    "link",
    "main",
    "menu",
    "menuitem",
    "nav",
    "noframes",
    "ol",
    "optgroup",
    "option",
    "p",
    "param",
    "search",
    "section",
    "source",
    "summary",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "ul",
];
/// Elements whose content Markdown leaves raw, blank lines included, and the end tags that close
/// such a block.
pub(super) const RAW_BLOCK: &[&str] = &["pre", "script", "style", "textarea"];
const RAW_BLOCK_ENDS: &[&str] = &["</pre>", "</script>", "</style>", "</textarea>"];

/// What ends an HTML block.
#[derive(Clone, Copy)]
enum BlockEnd {
    BlankLine,
    /// The line holding one of these.
    Holding(&'static [&'static str]),
}

impl BlockEnd {
    fn is_reached(self, line: &str) -> bool {
        match self {
            Self::BlankLine => line.trim().is_empty(),
            Self::Holding(ends) => {
                let line = line.to_ascii_lowercase();
                ends.iter().any(|end| line.contains(end))
            }
        }
    }
}

/// A line without the block quote and list markers it stands behind.
fn unwrapped(mut line: &str) -> &str {
    loop {
        let trimmed = line.trim_start_matches(' ');
        if line.len() - trimmed.len() > 3 {
            return line;
        }
        let number = trimmed.trim_start_matches(|c: char| c.is_ascii_digit());
        let item = (number.len() < trimmed.len())
            .then(|| {
                number
                    .strip_prefix(". ")
                    .or_else(|| number.strip_prefix(") "))
            })
            .flatten();
        let inner = trimmed
            .strip_prefix('>')
            .or_else(|| {
                ["- ", "* ", "+ "]
                    .iter()
                    .find_map(|m| trimmed.strip_prefix(m))
            })
            .or(item);
        match inner {
            Some(inner) => line = inner,
            None => return trimmed,
        }
    }
}

/// The end of the HTML block `line` starts, if it starts one.
fn block_start(line: &str, in_paragraph: bool) -> Option<BlockEnd> {
    let tag = line.strip_prefix('<')?;
    for (opener, end) in [
        ("!--", &["-->"]),
        ("![CDATA[", &["]]>"]),
        ("?", &["?>"]),
        ("!", &[">"]),
    ] {
        if tag.starts_with(opener) {
            return Some(BlockEnd::Holding(end));
        }
    }
    let closing = tag.starts_with('/');
    let tag = tag.strip_prefix('/').unwrap_or(tag);
    let after = tag.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '-');
    let name = tag.strip_suffix(after)?.to_ascii_lowercase();
    let ends_there = after.is_empty()
        || after.starts_with(char::is_whitespace)
        || after.starts_with('>')
        || after.starts_with("/>");
    if !name.starts_with(|c: char| c.is_ascii_alphabetic()) || !ends_there {
        return None;
    }
    if !closing && RAW_BLOCK.contains(&name.as_str()) {
        return Some(BlockEnd::Holding(RAW_BLOCK_ENDS));
    }
    // Any other tag alone on its line, which does not interrupt a paragraph.
    let alone = !in_paragraph && after.trim_end().ends_with('>') && !after.contains('<');
    (BLOCK_NAMES.contains(&name.as_str()) || alone).then_some(BlockEnd::BlankLine)
}

/// Follows which lines belong to an HTML block, where no fence opens.
#[derive(Default)]
struct HtmlBlocks {
    open: Option<BlockEnd>,
    fence: Option<(char, usize)>,
    in_paragraph: bool,
}

impl HtmlBlocks {
    fn holds(&mut self, line: &str) -> bool {
        let line = unwrapped(line);
        let blank = line.trim().is_empty();
        let in_paragraph = std::mem::replace(&mut self.in_paragraph, !blank);
        if let Some(end) = self.open {
            if end.is_reached(line) {
                self.open = None;
            }
            return !(blank && matches!(end, BlockEnd::BlankLine));
        }
        let found = fence(line);
        if let Some((c, len)) = self.fence {
            if found.is_some_and(|(next, n)| next == c && n >= len) {
                self.fence = None;
            }
            return false;
        }
        if found.is_some() {
            self.fence = found;
            return false;
        }
        let Some(end) = block_start(line, in_paragraph) else {
            return false;
        };
        if !end.is_reached(line) {
            self.open = Some(end);
        }
        true
    }
}

/// A line that is blank to `CommonMark`, which counts no other whitespace.
pub(super) fn is_blank_line(line: &str) -> bool {
    line.trim_matches([' ', '\t', '\r', '\n']).is_empty()
}

/// An open fence, as [`Certainty`] follows it.
struct Fence {
    marker: char,
    len: usize,
    indent: usize,
    /// Where the block starts, when it is certainly code.
    start: Option<usize>,
}

impl Fence {
    /// Whether `trimmed`, indented by `indent`, closes the fence to `CommonMark`.
    fn is_closed_by(&self, trimmed: &str, indent: usize) -> bool {
        let run = trimmed.trim_end_matches([' ', '\t']);
        indent <= self.indent + 3 && run.len() >= self.len && run.chars().all(|c| c == self.marker)
    }
}

/// What [`Certainty`] stands in.
#[derive(Default)]
enum Open {
    #[default]
    Nothing,
    Fence(Fence),
    /// The fences may be out of step with a renderer's, so nothing from here on is certain.
    Lost,
}

/// The line before, as indented code depends on it.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Previous {
    /// The start of the text, a blank line or a fence.
    #[default]
    Break,
    Text,
    Indented,
}

/// Follows what a renderer certainly reads as code. Whatever is open to doubt is left out.
#[derive(Default)]
struct Certainty {
    blocks: HtmlBlocks,
    open: Open,
    previous: Previous,
    /// Something earlier in the paragraph could take a later backtick of it.
    paragraph_taken: bool,
    /// A line since the last blank one starts with a tag.
    tagged: bool,
    /// A list may continue into indented lines.
    in_list: bool,
    ranges: Vec<Range<usize>>,
}

impl Certainty {
    /// Whether `text` holds what may take a later backtick: a tag, an escape, or a link target.
    fn may_take_backtick(text: &str) -> bool {
        text.contains(['<', '\\']) || text.contains("](") || text.contains("][")
    }

    /// Reads the line a renderer gets as `shown`, which the scan sees at `at`. Returns whether
    /// its code spans are certain up to the first tag or escape.
    fn read(&mut self, shown: &str, at: &Range<usize>) -> bool {
        let shown = shown.trim_end_matches('\n').trim_end_matches('\r');
        // A lone `\r` ends a line, and a byte order mark may or may not be seen.
        if shown.contains(['\r', '\u{feff}']) {
            self.open = Open::Lost;
        }
        let trimmed = shown.trim_start_matches(' ');
        let indent = shown.len() - trimmed.len();
        match &self.open {
            Open::Lost => false,
            Open::Fence(open) => {
                if open.is_closed_by(trimmed, indent) {
                    if let Some(start) = open.start {
                        self.ranges.push(start..at.end);
                    }
                    self.open = Open::Nothing;
                    self.previous = Previous::Break;
                    self.paragraph_taken = false;
                    self.tagged = false;
                    self.blocks.in_paragraph = false;
                } else if indent < open.indent && !is_blank_line(shown) {
                    // Whatever holds an indented fence may have ended it.
                    self.open = Open::Lost;
                }
                false
            }
            Open::Nothing => self.read_outside(shown, at),
        }
    }

    fn read_outside(&mut self, shown: &str, at: &Range<usize>) -> bool {
        let trimmed = shown.trim_start_matches(' ');
        let indent = shown.len() - trimmed.len();
        if let Some((marker, len)) = fence(trimmed) {
            let doubtful = self.blocks.open.is_some() || (indent == 0 && self.tagged);
            self.open = if doubtful {
                Open::Lost
            } else {
                Open::Fence(Fence {
                    marker,
                    len,
                    indent,
                    start: (indent == 0).then_some(at.start),
                })
            };
            self.in_list = indent > 0;
            self.previous = Previous::Break;
            return false;
        }
        // Behind a quote or list marker, or behind what a renderer may not count.
        let marked = shown.trim_start_matches(|c: char| {
            !c.is_ascii_graphic() || c.is_ascii_digit() || "->*+.)".contains(c)
        });
        if fence(marked).is_some() {
            self.open = Open::Lost;
            return false;
        }
        let html = self.blocks.holds(shown);
        if is_blank_line(shown) {
            self.paragraph_taken = false;
            self.tagged = false;
            if self.previous == Previous::Text {
                self.previous = Previous::Break;
            }
            return false;
        }
        let spans = !html && !self.paragraph_taken && !shown.contains('|');
        self.paragraph_taken |= shown.contains('`') || Self::may_take_backtick(shown);
        let indented = indent >= 4 || trimmed.starts_with('\t');
        if indented && !html && !self.in_list && self.previous != Previous::Text {
            match self.ranges.last_mut() {
                Some(block) if self.previous == Previous::Indented => block.end = at.end,
                _ => self.ranges.push(at.clone()),
            }
            self.previous = Previous::Indented;
            return false;
        }
        if !indented {
            let plain = shown.starts_with(|c: char| c.is_ascii_alphabetic() || c == '#');
            self.in_list = !plain || (self.previous == Previous::Text && self.in_list);
        }
        self.tagged |= unwrapped(shown).trim_start().starts_with('<');
        self.previous = Previous::Text;
        spans
    }

    /// Takes the leading `spans` of a line that no tag or escape could have broken up.
    fn take_spans(&mut self, line: &str, start: usize, spans: &[Range<usize>]) {
        let mut end = 0;
        for span in spans {
            let between = line.get(end..span.start - start).unwrap_or_default();
            if Self::may_take_backtick(between) {
                break;
            }
            self.ranges.push(span.clone());
            end = span.end - start;
        }
    }

    fn finish(mut self, len: usize) -> Vec<Range<usize>> {
        if let Open::Fence(Fence {
            start: Some(start), ..
        }) = self.open
        {
            self.ranges.push(start..len);
        }
        self.ranges
    }
}

/// Where the code and the HTML blocks of a Markdown text are.
#[derive(Debug, Default)]
pub(super) struct Code {
    /// Fenced and indented blocks and inline spans.
    ranges: Vec<Range<usize>>,
    /// The lines of HTML blocks, where a renderer passes code spans on as markup.
    html: Vec<Range<usize>>,
    /// What a renderer certainly reads as code.
    certain: Vec<Range<usize>>,
}

/// The one of the ordered, disjoint `ranges` that holds `at`.
fn holding(ranges: &[Range<usize>], at: usize) -> Option<&Range<usize>> {
    let next = ranges.partition_point(|range| range.end <= at);
    ranges.get(next).filter(|range| range.start <= at)
}

impl Code {
    /// Reads `text` as the scan sees it. `shown` is what a renderer gets, line for line, and
    /// without it nothing is certainly code.
    pub(super) fn of(text: &str, shown: Option<&str>) -> Self {
        let mut found = Self::default();
        let mut certainty = Certainty::default();
        let mut shown_lines = shown.map(|shown| shown.split_inclusive('\n'));
        let mut blocks = HtmlBlocks::default();
        let mut start = 0;
        for (line, kind) in code_lines(text) {
            let html = blocks.holds(line);
            if html {
                found.html.push(start..start + line.len());
            }
            let at = start..start + line.len();
            let shown = shown_lines.as_mut().and_then(Iterator::next);
            let certain_spans = shown.is_some_and(|shown| certainty.read(shown, &at));
            // Indentation makes no code inside an HTML block.
            if kind == Line::Fenced || (kind == Line::Indented && !html) {
                found.ranges.push(start..start + line.len());
            } else {
                let mut spans: Vec<_> = code_spans(line)
                    .into_iter()
                    .map(|(from, to)| start + from..start + to)
                    .collect();
                spans.sort_unstable_by_key(|span| span.start);
                if certain_spans && shown == Some(line) {
                    certainty.take_spans(line, start, &spans);
                }
                found.ranges.append(&mut spans);
            }
            start += line.len();
        }
        found.certain = certainty.finish(text.len());
        found
    }

    /// Whether the text at `at` may be shown as code.
    pub(super) fn contains(&self, at: usize) -> bool {
        holding(&self.ranges, at).is_some()
    }

    /// Whether `at` is in code outside every HTML block, so a tag there is certainly text.
    pub(super) fn is_literal(&self, at: usize) -> bool {
        self.contains(at) && holding(&self.html, at).is_none()
    }

    /// Where the code at `at` ends, if a renderer certainly reads it as code.
    pub(super) fn certain_end(&self, at: usize) -> Option<usize> {
        holding(&self.certain, at).map(|code| code.end)
    }
}

/// A link's URL with its brackets encoded, so no image or link syntax can sit inside it.
fn target_of(link: &PublisherLink) -> String {
    link.as_str().replace('[', "%5B").replace(']', "%5D")
}

/// Images become their alt text, inside code blocks too (NFR-SEC-002). Code is not recognised,
/// so an image cannot hide behind something that only looks like it.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
pub(super) fn strip_images(text: &str, removed: &mut RemovedContent) -> String {
    if !text.contains("![") {
        return text.to_string();
    }
    let matched = brackets(text, &HashMap::new());
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    // The closing bracket of an image's alt text, and where its target ends.
    let mut skips: HashMap<usize, usize> = HashMap::new();
    for (at, byte) in text.bytes().enumerate() {
        if at < copied {
            continue;
        }
        if let Some(resume) = skips.remove(&at) {
            out.push_str(&text[copied..at]);
            copied = resume;
        } else if byte == b'!'
            && let Some(&close) = matched.get(&(at + 1))
            && let Some(&end) = matched.get(&(close + 1))
        {
            out.push_str(&text[copied..at]);
            copied = at + 2;
            skips.insert(close, end + 1);
            removed.images += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

pub(super) fn filter_links(text: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(text.len());
    // Only a real fence: what merely looks like code is rendered as links.
    let mut open: Option<(char, usize)> = None;
    let mut prose = String::new();
    let mut after_definition = false;
    for line in text.split_inclusive('\n') {
        // A title on the line below a definition is shown only on hover.
        let title = std::mem::take(&mut after_definition)
            && line.starts_with([' ', '\t'])
            && line.trim_start().starts_with(['"', '\'', '(']);
        if title {
            continue;
        }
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
            after_definition = true;
            match PublisherLink::parse(url) {
                Some(link) => {
                    out.push_str(label);
                    out.push(' ');
                    out.push_str(&target_of(&link));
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
    let code = code_spans(text);
    (brackets(text, &code), code)
}

/// The inline code spans of `text`, start to end.
fn code_spans(text: &str) -> HashMap<usize, usize> {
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

    code
}

/// The position of the closer of every `[` or `(` outside the `code` ranges.
fn brackets(text: &str, code: &HashMap<usize, usize>) -> HashMap<usize, usize> {
    let bytes = text.as_bytes();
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
    matched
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
                    pending.insert(close, (format!("]({})", target_of(&link)), end + 1));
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
