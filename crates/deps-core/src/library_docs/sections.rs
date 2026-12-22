//! Cutting a sanitised document into bounded, deterministic parts (FR-008, NFR-SEC-003).
//!
//! Every cap is measured in JSON-escaped bytes: metadata 2 KiB, section list 4 KiB, content
//! 9 KiB, so the publisher-controlled part of one answer stays below 16 KiB.

use std::num::NonZeroU32;

use super::sanitize::{RemovedContent, fence};
use super::{DocFormat, PublisherLink, Readme, ReleaseDocs, sanitize};

const METADATA_BUDGET: usize = 1900;
const MIN_DESCRIPTION: usize = 512;
const MAX_DEPRECATION: usize = 256;
const LIST_BUDGET: usize = 4 * 1024;
pub(super) const CONTENT_BUDGET: usize = 9 * 1024;
const MAX_TITLE: usize = 80;

/// The ordinal of one part of a document, starting at 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionId(NonZeroU32);

impl SectionId {
    /// The first part.
    pub const FIRST: Self = Self(NonZeroU32::MIN);

    /// The part numbered `id`; `None` for zero.
    #[must_use]
    pub const fn new(id: u32) -> Option<Self> {
        match NonZeroU32::new(id) {
            Some(id) => Some(Self(id)),
            None => None,
        }
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// One entry of the section list. Its title is publisher text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionEntry {
    /// The part's identifier.
    pub id: SectionId,
    /// The heading the part falls under.
    pub title: String,
}

/// A metadata field of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataField {
    /// The description.
    Description,
    /// The deprecation message.
    Deprecation,
    /// The documentation link.
    Documentation,
    /// The repository link.
    Repository,
    /// The home page link.
    Homepage,
    /// The changelog link.
    Changelog,
    /// Whether the registry hides the release from its version lists.
    Unlisted,
}

impl MetadataField {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Description => "description",
            Self::Deprecation => "deprecation",
            Self::Documentation => "documentation",
            Self::Repository => "repository",
            Self::Homepage => "homepage",
            Self::Changelog => "changelog",
            Self::Unlisted => "unlisted",
        }
    }
}

/// The links of an answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links {
    /// Documentation site.
    pub documentation: Option<PublisherLink>,
    /// Source repository.
    pub repository: Option<PublisherLink>,
    /// Project home page.
    pub homepage: Option<PublisherLink>,
    /// Changelog.
    pub changelog: Option<PublisherLink>,
}

/// A release ready to be returned: sanitised, sectioned and within the caps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    /// Publisher description.
    pub description: Option<String>,
    /// Publisher links.
    pub links: Links,
    /// Deprecation message.
    pub deprecation: Option<String>,
    /// The section list, starting at the requested part.
    pub sections: Vec<SectionEntry>,
    /// Number of parts in the document.
    pub sections_total: usize,
    /// The requested part and the ones that fit after it.
    pub content: Option<String>,
    /// The first part not included.
    pub next: Option<SectionId>,
    /// Whether the README had text but sanitisation left nothing.
    pub emptied: bool,
    /// What sanitisation took out.
    pub removed: RemovedContent,
    /// Metadata cut short.
    pub truncated_fields: Vec<MetadataField>,
    /// Metadata left out: a link that is not plain `https`, or no room.
    pub omitted_fields: Vec<MetadataField>,
}

/// The requested part does not exist in this document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no such section")]
pub struct UnknownSection;

/// Sanitises and sections `docs`, returning the content from `section` on.
///
/// The same input gives the same bytes.
///
/// # Errors
///
/// Returns [`UnknownSection`] when `section` is past the last part.
///
/// # Examples
///
/// ```
/// use deps_core::library_docs::{DocFormat, Readme, ReadmeScope, ReleaseDocs, render};
///
/// let docs = ReleaseDocs::new(Readme::Text {
///     raw: "# Title\n\ntext".to_string(),
///     format: DocFormat::Markdown,
///     scope: ReadmeScope::Release,
/// });
/// let rendered = render(&docs, None)?;
/// assert_eq!(rendered.sections_total, 1);
/// assert_eq!(rendered.next, None);
/// # Ok::<(), deps_core::library_docs::UnknownSection>(())
/// ```
pub fn render(docs: &ReleaseDocs, section: Option<SectionId>) -> Result<Rendered, UnknownSection> {
    let mut rendered = Rendered::default();
    metadata(docs, &mut rendered);
    let chunks = match &docs.readme {
        Readme::Text { raw, format, .. } => {
            let clean = sanitize(raw, *format);
            rendered.removed.add(clean.removed());
            rendered.emptied = clean.text().is_empty();
            chunks(clean.text(), *format)
        }
        Readme::NotPublished
        | Readme::LinksOnly
        | Readme::Unsupported
        | Readme::OmittedForBudget => Vec::new(),
    };
    rendered.sections_total = chunks.len();
    let start = section.unwrap_or(SectionId::FIRST).get() as usize - 1;
    if start >= chunks.len() {
        return if section.is_some() {
            Err(UnknownSection)
        } else {
            Ok(rendered)
        };
    }
    let id_at = |index: usize| u32::try_from(index + 1).ok().and_then(SectionId::new);

    let mut used = 0;
    for (index, chunk) in chunks.iter().enumerate().skip(start) {
        let Some(id) = id_at(index) else { break };
        used += escaped_len(&chunk.title) + 24;
        if used > LIST_BUDGET {
            break;
        }
        rendered.sections.push(SectionEntry {
            id,
            title: chunk.title.clone(),
        });
    }

    let mut content = String::new();
    let mut size = 0;
    for (index, chunk) in chunks.iter().enumerate().skip(start) {
        let more = escaped_len(&chunk.body);
        if index > start && size + more > CONTENT_BUDGET {
            rendered.next = id_at(index);
            break;
        }
        size += more;
        content.push_str(&chunk.body);
    }
    rendered.content = Some(content);
    Ok(rendered)
}

fn metadata(docs: &ReleaseDocs, rendered: &mut Rendered) {
    let mut links = Links::default();
    for (raw, slot, field) in [
        (
            &docs.links.documentation,
            &mut links.documentation,
            MetadataField::Documentation,
        ),
        (
            &docs.links.repository,
            &mut links.repository,
            MetadataField::Repository,
        ),
        (
            &docs.links.homepage,
            &mut links.homepage,
            MetadataField::Homepage,
        ),
        (
            &docs.links.changelog,
            &mut links.changelog,
            MetadataField::Changelog,
        ),
    ] {
        if let Some(raw) = raw.as_deref().filter(|raw| !raw.trim().is_empty()) {
            *slot = PublisherLink::parse(raw);
            if slot.is_none() {
                rendered.omitted_fields.push(field);
                rendered.removed.links += 1;
            }
        }
    }
    let mut text = |raw: &Option<String>| {
        let clean = sanitize(raw.as_deref()?, DocFormat::Markdown);
        rendered.removed.add(clean.removed());
        Some(clean.text().to_string()).filter(|text| !text.is_empty())
    };
    let description = text(&docs.description);
    let deprecation = text(&docs.deprecation);

    let deprecation = deprecation.map(|message| {
        truncate(
            message,
            MAX_DEPRECATION,
            MetadataField::Deprecation,
            rendered,
        )
    });
    let fixed = deprecation.as_deref().map_or(0, escaped_len);
    let link_bytes = |links: &Links| {
        [
            &links.documentation,
            &links.repository,
            &links.homepage,
            &links.changelog,
        ]
        .into_iter()
        .flatten()
        .map(|link| escaped_len(link.as_str()) + 20)
        .sum::<usize>()
    };
    let room = METADATA_BUDGET
        .saturating_sub(fixed + link_bytes(&links))
        .max(MIN_DESCRIPTION);
    rendered.description = description
        .map(|description| truncate(description, room, MetadataField::Description, rendered));
    let described = rendered.description.as_deref().map_or(0, escaped_len);
    let mut total = fixed + described + link_bytes(&links);
    for field in [
        MetadataField::Changelog,
        MetadataField::Homepage,
        MetadataField::Documentation,
        MetadataField::Repository,
    ] {
        if total <= METADATA_BUDGET {
            break;
        }
        let slot = match field {
            MetadataField::Changelog => &mut links.changelog,
            MetadataField::Homepage => &mut links.homepage,
            MetadataField::Documentation => &mut links.documentation,
            MetadataField::Repository => &mut links.repository,
            MetadataField::Description | MetadataField::Deprecation | MetadataField::Unlisted => {
                continue;
            }
        };
        if slot.take().is_some() {
            rendered.omitted_fields.push(field);
            total = fixed + described + link_bytes(&links);
        }
    }
    for &field in &docs.not_read {
        // A listing may have supplied what the release's own files left unread.
        let supplied = field == MetadataField::Deprecation && docs.deprecation.is_some();
        if !supplied && !rendered.omitted_fields.contains(&field) {
            rendered.omitted_fields.push(field);
        }
    }
    rendered.links = links;
    rendered.deprecation = deprecation;
}

fn truncate(
    mut text: String,
    budget: usize,
    field: MetadataField,
    rendered: &mut Rendered,
) -> String {
    let end = prefix_within(&text, budget);
    if end < text.len() {
        text.truncate(end);
        rendered.truncated_fields.push(field);
    }
    text
}

/// Bytes `c` occupies inside a JSON string.
const fn escaped_char_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' => 2,
        '\0'..'\u{20}' => 6,
        _ => c.len_utf8(),
    }
}

fn escaped_len(text: &str) -> usize {
    text.chars().map(escaped_char_len).sum()
}

/// Length of the longest prefix of `text` whose escaped form fits `budget`.
fn prefix_within(text: &str, budget: usize) -> usize {
    let mut used = 0;
    for (at, c) in text.char_indices() {
        used += escaped_char_len(c);
        if used > budget {
            return at;
        }
    }
    text.len()
}

struct Chunk {
    title: String,
    body: String,
}

/// The heading `line` carries, given the line after it.
fn heading<'a>(line: &'a str, next: &str, format: DocFormat) -> Option<&'a str> {
    let line = line.trim_end();
    match format {
        DocFormat::Markdown | DocFormat::Html => {
            let title = line.trim_start_matches('#');
            let level = line.len() - title.len();
            ((1..=6).contains(&level) && title.starts_with(' ')).then(|| title.trim())
        }
        DocFormat::Rst => {
            let underline = next.trim_end();
            let marker = underline.chars().next()?;
            (!line.is_empty()
                && !line.starts_with(char::is_whitespace)
                && "=-~^\"'`*+#:.".contains(marker)
                && underline.len() >= 3.min(line.len())
                && underline.chars().all(|c| c == marker)
                && line.chars().any(char::is_alphanumeric))
            .then_some(line)
        }
        DocFormat::Plain => None,
    }
}

/// Splits `text` at headings, then at line boundaries where a section exceeds the cap.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn chunks(text: &str, format: DocFormat) -> Vec<Chunk> {
    let mut chunks = Vec::new();
    let mut title = String::new();
    let mut body = String::new();
    let mut size = 0;
    let mut open_fence: Option<(char, usize)> = None;
    // Inside a `<pre>` block, whose neutralised tags stay in the text, `#` starts no heading.
    let mut preformatted = false;
    let mut flush = |title: &str, body: &mut String| {
        if !body.is_empty() {
            chunks.push(Chunk {
                title: title[..prefix_within(title, MAX_TITLE)].to_string(),
                body: std::mem::take(body),
            });
        }
    };
    let mut lines = text.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let next = lines.peek().copied().unwrap_or_default();
        let marker = fence(line).filter(|_| format != DocFormat::Rst);
        preformatted |= format == DocFormat::Markdown
            && open_fence.is_none()
            && line.trim_start().starts_with("< pre>");
        match (open_fence, marker) {
            (Some((c, len)), Some((other, n))) if c == other && n >= len => open_fence = None,
            (None, Some(_)) => open_fence = marker,
            (None, None) => {
                if let Some(found) = heading(line, next, format).filter(|_| !preformatted) {
                    flush(&title, &mut body);
                    size = 0;
                    title = found.to_string();
                }
            }
            (Some(_), _) => {}
        }
        preformatted &= !line.contains("< /pre>");
        let mut rest = line;
        while !rest.is_empty() {
            // Only a budget's worth is scanned, however long the line is.
            let fit = prefix_within(rest, CONTENT_BUDGET - size);
            if fit == rest.len() {
                body.push_str(rest);
                size += escaped_len(rest);
                break;
            }
            if size > 0 {
                flush(&title, &mut body);
                size = 0;
                continue;
            }
            let (head, tail) = rest.split_at(fit);
            body.push_str(head);
            flush(&title, &mut body);
            rest = tail;
        }
    }
    flush(&title, &mut body);
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::library_docs::{RawLinks, ReadmeScope};

    fn docs(raw: String) -> ReleaseDocs {
        ReleaseDocs::new(Readme::Text {
            raw,
            format: DocFormat::Markdown,
            scope: ReadmeScope::Release,
        })
    }

    #[test]
    fn every_part_is_reachable_and_bounded() {
        let filler = "lorem \"q\" ".repeat(120);
        let raw: String = (0..40)
            .map(|i| format!("## H{i}\n\n{filler} end-{i};\n\n"))
            .chain(std::iter::once("x".repeat(40_000)))
            .collect();
        let docs = docs(raw);
        let mut all = String::new();
        let mut section = None;
        loop {
            let rendered = render(&docs, section).unwrap();
            let content = rendered.content.unwrap();
            assert!(escaped_len(&content) <= CONTENT_BUDGET);
            all.push_str(&content);
            match rendered.next {
                Some(next) => section = Some(next),
                None => break,
            }
        }
        for i in 0..40 {
            assert!(all.contains(&format!("end-{i};")), "{i}");
        }
        assert_eq!(render(&docs, SectionId::new(9999)), Err(UnknownSection));
    }

    #[test]
    fn headings_inside_preformatted_blocks_do_not_split() {
        let docs = docs("## A\n\n<pre>\n# x\n</pre>\n\n`<pre>` shown\n\n## B\n".to_string());
        let titles: Vec<_> = render(&docs, None)
            .unwrap()
            .sections
            .into_iter()
            .map(|section| section.title)
            .collect();
        assert_eq!(titles, ["A", "B"]);
    }

    #[test]
    fn a_deprecation_that_was_supplied_is_not_omitted() {
        let mut docs = docs("text".to_string());
        docs.not_read = vec![MetadataField::Deprecation, MetadataField::Unlisted];
        docs.deprecation = Some("use y".to_string());
        assert_eq!(
            render(&docs, None).unwrap().omitted_fields,
            [MetadataField::Unlisted]
        );
    }

    #[test]
    fn headings_inside_fences_do_not_split() {
        let rendered = render(&docs("# A\n```\n# not\n```\n".into()), None).unwrap();
        assert_eq!(rendered.sections_total, 1);
        assert_eq!(rendered.sections[0].title, "A");
    }

    #[test]
    fn metadata_stays_within_its_budget() {
        let long = format!("https://example.com/{}", "a".repeat(480));
        let docs = ReleaseDocs {
            description: Some("d".repeat(10_000)),
            links: RawLinks {
                documentation: Some(long.clone()),
                repository: Some(long.clone()),
                homepage: Some(long.clone()),
                changelog: Some(long),
            },
            ..ReleaseDocs::new(Readme::LinksOnly)
        };
        let rendered = render(&docs, None).unwrap();
        assert!(
            rendered
                .truncated_fields
                .contains(&MetadataField::Description)
        );
        assert!(rendered.omitted_fields.contains(&MetadataField::Changelog));
        let links = [&rendered.links.documentation, &rendered.links.repository];
        let used: usize = links.into_iter().flatten().map(|l| l.as_str().len()).sum();
        assert!(used + rendered.description.unwrap().len() <= 2048);
    }
}
