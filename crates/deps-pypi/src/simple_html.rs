//! PEP 503 Simple Repository HTML fallback for alternate indexes (spec 033 FR-004).
//!
//! Self-hosted indexes (devpi, Artifactory, Azure Artifacts) do not reliably honour the
//! PEP 691 `Accept` negotiation and answer with the HTML project page. This module extracts
//! the release files from such a page: one `<a>` per file, the anchor text (falling back to
//! the `href` basename) being the filename and `data-yanked` marking a yanked file.
//! `data-requires-python` is tolerated but not surfaced, since the JSON path does not
//! surface it either.

use crate::registry::WireProjectStatus;
use deps_core::xml_text::decode_reference;
use std::borrow::Cow;

/// The representation of a Simple API response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SimpleFormat {
    /// PEP 691 JSON.
    Json,
    /// PEP 503 HTML.
    Html,
}

impl SimpleFormat {
    /// Sniffs the representation from the body: HTML pages start with `<` (a doctype or a
    /// tag) after optional whitespace/BOM, while a JSON document starts with `{`.
    pub(crate) fn sniff(body: &[u8]) -> Self {
        let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
        match body.iter().find(|b| !b.is_ascii_whitespace()) {
            Some(b'<') => Self::Html,
            _ => Self::Json,
        }
    }
}

/// A release file listed by a PEP 503 project page.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HtmlFile {
    pub(crate) filename: String,
    pub(crate) yanked: bool,
}

/// Extracts every release file from a PEP 503 project page.
///
/// Lenient by design: malformed markup yields whatever anchors could be read before the
/// damage, never an error.
pub(crate) fn parse_anchors(html: &[u8]) -> Vec<HtmlFile> {
    let html = strip_inert_markup(html);
    let html = html.as_slice();
    let mut files = Vec::new();
    let mut pos = 0;
    while let Some(open) = find_anchor_open(html, pos) {
        let Some(tag) = parse_tag(html, open) else {
            break;
        };
        let text_end = find_ci(html, b"</a", tag.end).unwrap_or(html.len());
        let text = strip_tags(html.get(tag.end..text_end).unwrap_or_default());
        pos = text_end;

        let from_text = decode_entities(text.trim()).into_owned();
        let filename = if from_text.is_empty() {
            tag.href.as_deref().map_or_default(href_basename)
        } else {
            from_text
        };
        if !filename.is_empty() {
            files.push(HtmlFile {
                filename,
                yanked: tag.yanked,
            });
        }
    }
    files
}

/// Whether the page carries the PEP 629 `<meta name="pypi:repository-version">` marker, the
/// positive signal that it is a Simple Repository page even when it lists no files.
pub(crate) fn declares_repository_version(html: &[u8]) -> bool {
    meta_content(html, "pypi:repository-version").is_some()
}

/// The PEP 792 project status a page declares through `<meta name="pypi:project-status">` and
/// the optional `pypi:project-status-reason`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HtmlProjectStatus {
    pub(crate) status: WireProjectStatus,
    pub(crate) reason: Option<String>,
}

/// Reads the PEP 792 project-status meta tags, `None` when the page declares no status.
pub(crate) fn project_status(html: &[u8]) -> Option<HtmlProjectStatus> {
    let status = meta_content(html, "pypi:project-status")?;
    Some(HtmlProjectStatus {
        status: WireProjectStatus::from_token(&status),
        reason: meta_content(html, "pypi:project-status-reason"),
    })
}

/// The `content` of the first `<meta>` tag named `name` (case-insensitive); an empty string
/// when the tag has no `content`, `None` when no such tag exists.
fn meta_content(html: &[u8], name: &str) -> Option<String> {
    let html = strip_inert_markup(html);
    let mut pos = 0;
    while let Some(lt) = html
        .get(pos..)
        .and_then(|r| r.iter().position(|&b| b == b'<'))
    {
        let start = pos + lt + 1;
        let name_len = html.get(start..).map_or(0, |r| {
            r.iter().take_while(|b| b.is_ascii_alphanumeric()).count()
        });
        let tag_name = html.get(start..start + name_len).unwrap_or_default();
        let Some((attributes, end)) = (name_len > 0)
            .then(|| parse_attributes(&html, start + name_len))
            .flatten()
        else {
            if name_len == 0 {
                pos = start;
                continue;
            }
            // An unterminated tag swallows the rest of the page; stop instead of rescanning
            // it from every later `<`, which would be quadratic.
            return None;
        };
        if tag_name.eq_ignore_ascii_case(b"meta") {
            let attr = |key: &[u8]| {
                attributes
                    .iter()
                    .find(|(attr, _)| attr == key)
                    .map(|(_, value)| value.as_deref())
            };
            if attr(b"name")
                .flatten()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case(name))
            {
                return Some(
                    attr(b"content")
                        .flatten()
                        .map(|v| decode_entities(v).into_owned())
                        .unwrap_or_default(),
                );
            }
        }
        pos = end;
    }
    None
}

/// Removes comments and `<script>`/`<style>` bodies so markup inside them is never read as
/// an anchor or a meta tag.
fn strip_inert_markup(html: &[u8]) -> Vec<u8> {
    const INERT: [(&[u8], &[u8]); 3] = [
        (b"<!--", b"-->"),
        (b"<script", b"</script"),
        (b"<style", b"</style"),
    ];
    let mut out = Vec::with_capacity(html.len());
    let mut pos = 0;
    while pos < html.len() {
        let hit = INERT.iter().find(|(open, _)| {
            html.get(pos..pos + open.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(open))
        });
        match hit {
            Some((_, close)) => {
                let after = find_ci(html, close, pos).map_or(html.len(), |i| i + close.len());
                pos = if *close == b"-->" {
                    after
                } else {
                    html.get(after..)
                        .and_then(|rest| rest.iter().position(|&b| b == b'>'))
                        .map_or(html.len(), |i| after + i + 1)
                };
            }
            None => {
                out.extend(html.get(pos).copied());
                pos += 1;
            }
        }
    }
    out
}

struct Tag {
    href: Option<String>,
    yanked: bool,
    end: usize,
}

fn find_ci(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|i| i + from)
}

/// Index just after `<a` of the next anchor start tag at or after `from`.
fn find_anchor_open(html: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let found = find_ci(html, b"<a", at)? + 2;
        if matches!(html.get(found), Some(b) if b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
        {
            return Some(found);
        }
        at = found;
    }
}

type Attributes = Vec<(Vec<u8>, Option<String>)>;

/// Reads the attributes of the start tag whose name ended at `pos` as `(lowercased name,
/// value)` pairs, plus the index after the closing `>`; `None` if the tag never closes.
fn parse_attributes(html: &[u8], mut pos: usize) -> Option<(Attributes, usize)> {
    let mut attributes = Vec::new();
    loop {
        while matches!(html.get(pos), Some(b) if b.is_ascii_whitespace() || *b == b'/') {
            pos += 1;
        }
        if html.get(pos)? == &b'>' {
            return Some((attributes, pos + 1));
        }
        let name_start = pos;
        while matches!(html.get(pos), Some(b) if !b.is_ascii_whitespace() && !matches!(b, b'=' | b'>' | b'/'))
        {
            pos += 1;
        }
        let name = html.get(name_start..pos)?.to_ascii_lowercase();
        while matches!(html.get(pos), Some(b) if b.is_ascii_whitespace()) {
            pos += 1;
        }
        let mut value = None;
        if html.get(pos) == Some(&b'=') {
            pos += 1;
            while matches!(html.get(pos), Some(b) if b.is_ascii_whitespace()) {
                pos += 1;
            }
            let (val, next) = read_attr_value(html, pos)?;
            value = Some(val);
            pos = next;
        }
        attributes.push((name, value));
        if pos == name_start {
            pos += 1;
        }
    }
}

/// Reads the `href` and `data-yanked` attributes of the anchor start tag ending at `pos`.
fn parse_tag(html: &[u8], pos: usize) -> Option<Tag> {
    let (attributes, end) = parse_attributes(html, pos)?;
    let mut href = None;
    let mut yanked = false;
    for (name, value) in attributes {
        match name.as_slice() {
            b"href" => href = value.map(|v| decode_entities(&v).into_owned()),
            b"data-yanked" => yanked = true,
            _ => {}
        }
    }
    Some(Tag { href, yanked, end })
}

fn read_attr_value(html: &[u8], pos: usize) -> Option<(String, usize)> {
    match html.get(pos)? {
        quote @ (b'"' | b'\'') => {
            let start = pos + 1;
            let len = html.get(start..)?.iter().position(|b| b == quote)?;
            let value = html.get(start..start + len)?;
            Some((String::from_utf8_lossy(value).into_owned(), start + len + 1))
        }
        _ => {
            let len = html
                .get(pos..)?
                .iter()
                .position(|b| b.is_ascii_whitespace() || *b == b'>')
                .unwrap_or(html.len() - pos);
            let value = html.get(pos..pos + len)?;
            Some((String::from_utf8_lossy(value).into_owned(), pos + len))
        }
    }
}

fn strip_tags(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_tag = false;
    for &b in bytes {
        match (in_tag, b) {
            (false, b'<') => in_tag = true,
            (true, b'>') => in_tag = false,
            (false, _) => out.push(b),
            (true, _) => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Last path segment of `href`, without fragment/query, percent-decoded.
fn href_basename(href: &str) -> String {
    let path = href.split(['#', '?']).next().unwrap_or_default();
    let last = path.rsplit('/').next().unwrap_or_default();
    urlencoding::decode(last).map_or_else(|_| last.to_owned(), Cow::into_owned)
}

fn decode_entities(text: &str) -> Cow<'_, str> {
    if !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(rest.get(..amp).unwrap_or_default());
        let tail = rest.get(amp..).unwrap_or_default();
        let decoded = tail
            .find(';')
            .filter(|&semi| semi <= 10)
            .and_then(|semi| Some((entity_text(tail.get(1..semi)?)?, semi)));
        match decoded {
            Some((decoded, semi)) => {
                out.push_str(&decoded);
                rest = tail.get(semi + 1..).unwrap_or_default();
            }
            None => {
                out.push('&');
                rest = tail.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// [`decode_reference`], also accepting HTML's `&#X..;` spelling.
fn entity_text(name: &str) -> Option<String> {
    match name.strip_prefix("#X") {
        Some(hex) => decode_reference(&format!("#x{hex}")),
        None => decode_reference(name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn signed_numeric_reference_is_kept_literally() {
        assert_eq!(decode_entities("1&#+46;0 a&b &#X2E;"), "1&#+46;0 a&b .");
    }

    #[test]
    fn project_status_reads_status_and_reason_case_insensitively() {
        let page = br#"<META NAME="PyPI:Project-Status" CONTENT=" Quarantined "><meta name="pypi:project-status-reason" content="bad &amp; worse">"#;
        assert_eq!(
            project_status(page),
            Some(HtmlProjectStatus {
                status: WireProjectStatus::Quarantined,
                reason: Some("bad & worse".to_owned()),
            })
        );
        assert_eq!(project_status(b"<html></html>"), None);
        assert_eq!(
            project_status(b"<!-- <meta name=\"pypi:project-status\" content=\"quarantined\"> -->"),
            None
        );
    }

    fn files(html: &str) -> Vec<(String, bool)> {
        parse_anchors(html.as_bytes())
            .into_iter()
            .map(|f| (f.filename, f.yanked))
            .collect()
    }

    #[test]
    fn sniff_distinguishes_html_from_json() {
        assert_eq!(
            SimpleFormat::sniff(b"  \n<!DOCTYPE html>"),
            SimpleFormat::Html
        );
        assert_eq!(
            SimpleFormat::sniff(b"\xEF\xBB\xBF<html>"),
            SimpleFormat::Html
        );
        assert_eq!(
            SimpleFormat::sniff(b"{\"versions\": []}"),
            SimpleFormat::Json
        );
        assert_eq!(SimpleFormat::sniff(b""), SimpleFormat::Json);
    }

    #[test]
    fn parses_pep503_listing() {
        let html = r#"<!DOCTYPE html><html><body>
<a href="../../packages/pkg-1.0.0.tar.gz#sha256=abc" data-requires-python="&gt;=3.8">pkg-1.0.0.tar.gz</a><br/>
<A HREF='pkg-2.0.0-py3-none-any.whl' data-yanked="broken">pkg-2.0.0-py3-none-any.whl</A>
</body></html>"#;
        assert_eq!(
            files(html),
            vec![
                ("pkg-1.0.0.tar.gz".to_owned(), false),
                ("pkg-2.0.0-py3-none-any.whl".to_owned(), true),
            ]
        );
    }

    #[test]
    fn bare_data_yanked_attribute_marks_yanked() {
        assert_eq!(
            files(r#"<a href="p-1.0.tar.gz" data-yanked>p-1.0.tar.gz</a>"#),
            vec![("p-1.0.tar.gz".to_owned(), true)]
        );
    }

    #[test]
    fn falls_back_to_href_basename_when_text_empty() {
        assert_eq!(
            files(r#"<a href="/files/p-1.0%2Bcpu.tar.gz?x=1#frag"></a>"#),
            vec![("p-1.0+cpu.tar.gz".to_owned(), false)]
        );
    }

    #[test]
    fn decodes_entities_and_ignores_nested_tags() {
        assert_eq!(
            files(r#"<a href="x"><b>a&amp;b&#45;1.0&#x2e;zip</b></a>"#),
            vec![("a&b-1.0.zip".to_owned(), false)]
        );
    }

    #[test]
    fn attribute_values_may_contain_angle_brackets() {
        assert_eq!(
            files(r#"<a data-requires-python=">=3.8,<4" href="p-1.0.tar.gz">p-1.0.tar.gz</a>"#),
            vec![("p-1.0.tar.gz".to_owned(), false)]
        );
    }

    #[test]
    fn ignores_non_anchor_tags_sharing_the_prefix() {
        assert_eq!(
            files(r#"<abbr>x</abbr><address>y</address><a href="p-1.tar.gz">p-1.tar.gz</a>"#),
            vec![("p-1.tar.gz".to_owned(), false)]
        );
    }

    #[test]
    fn malformed_html_never_panics_and_keeps_earlier_anchors() {
        let out = files(r#"<a href="p-1.tar.gz">p-1.tar.gz</a><a href="p-2.tar.gz"#);
        assert_eq!(out, vec![("p-1.tar.gz".to_owned(), false)]);
        assert_matches!(files("<a").as_slice(), []);
        assert_matches!(files("<a href=\"").as_slice(), []);
        assert_matches!(files("<<<>>> &&& <a/>").as_slice(), []);
        assert_eq!(
            files(r#"<a href="p-1.tar.gz">p-1.tar.gz"#),
            vec![("p-1.tar.gz".to_owned(), false)]
        );
    }

    #[test]
    fn anchors_inside_comments_and_scripts_are_ignored() {
        let html = r#"<!-- <a href="x">c-1.0.tar.gz</a> --><script>var a = '<a href="y">s-1.0.tar.gz</a>';</script>
<a href="p-1.tar.gz">p-1.tar.gz</a>"#;
        assert_eq!(files(html), vec![("p-1.tar.gz".to_owned(), false)]);
    }

    #[test]
    fn repository_version_meta_is_detected_only_outside_comments() {
        assert!(declares_repository_version(
            br#"<html><head><meta name="pypi:repository-version" content="1.0"></head></html>"#
        ));
        assert!(!declares_repository_version(
            br#"<!-- <meta name="pypi:repository-version" content="1.0"> --><html></html>"#
        ));
        assert!(!declares_repository_version(
            b"<html><meta charset=utf-8></html>"
        ));
    }

    #[test]
    fn hostile_unterminated_tags_are_scanned_in_linear_time() {
        let hostile = "<m ".repeat(50_000);
        let started = std::time::Instant::now();

        assert!(!declares_repository_version(hostile.as_bytes()));
        assert!(parse_anchors(hostile.as_bytes()).is_empty());

        // Quadratic rescanning of this 150 KB body takes tens of seconds; linear takes
        // milliseconds, so the loose bound cannot flake.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn invalid_utf8_is_replaced_not_fatal() {
        let out = parse_anchors(b"<a href=\"x\">p-1\xFF.tar.gz</a>");
        assert_eq!(out.len(), 1);
    }
}
