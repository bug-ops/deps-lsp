//! Bounded parsing of a package's `.nuspec` manifest.

use deps_core::xml_bounds::exhausted_with;
use deps_core::xml_text::{ElementText, decode_references};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

const MAX_EVENTS: usize = 4096;
const MAX_BYTES: usize = 1024 * 1024;

/// What a `.nuspec` says about its package.
///
/// # Examples
///
/// ```
/// use deps_nuget::nuspec::parse_nuspec;
///
/// let nuspec = parse_nuspec(
///     b"<package><metadata><description>d</description><readme>a.md</readme></metadata></package>",
/// );
/// assert_eq!(nuspec.description.as_deref(), Some("d"));
/// assert!(nuspec.has_readme);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nuspec {
    /// `<description>`.
    pub description: Option<String>,
    /// `<projectUrl>`.
    pub project_url: Option<String>,
    /// The `url` attribute of `<repository>`.
    pub repository_url: Option<String>,
    /// Whether the package declares a `<readme>` file.
    pub has_readme: bool,
}

#[derive(Clone, Copy)]
enum Field {
    Description,
    ProjectUrl,
}

fn repository_url(element: &BytesStart<'_>) -> Option<String> {
    element
        .attributes()
        .flatten()
        .find(|attribute| attribute.key.local_name().as_ref() == "url")
        .and_then(|attribute| decode_references(&attribute.value))
}

/// Parses `data`; anything unreadable or past the scan bounds is left out.
#[must_use]
pub fn parse_nuspec(data: &[u8]) -> Nuspec {
    let mut nuspec = Nuspec::default();
    let Ok(content) = std::str::from_utf8(data) else {
        return nuspec;
    };
    let content = content.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(content);
    let mut open: Option<(Field, ElementText)> = None;
    let mut events = 0;
    // `<package>` is depth 1, `<metadata>` 2, its fields 3.
    let mut depth = 0_usize;
    loop {
        events += 1;
        if exhausted_with(events, reader.buffer_position(), MAX_EVENTS, MAX_BYTES) {
            break;
        }
        let position = reader.buffer_position();
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                depth += 1;
                if depth == 3 {
                    match element.local_name().as_ref() {
                        "description" => open = Some((Field::Description, ElementText::open())),
                        "projectUrl" => open = Some((Field::ProjectUrl, ElementText::open())),
                        "readme" => nuspec.has_readme = true,
                        "repository" => nuspec.repository_url = repository_url(&element),
                        _ => {}
                    }
                }
            }
            Ok(Event::Empty(element)) => {
                if depth == 2 && element.local_name().as_ref() == "repository" {
                    nuspec.repository_url = repository_url(&element);
                }
            }
            Ok(Event::Text(event)) => {
                if let Some((_, text)) = open.as_mut() {
                    text.push_fragment(content, &event, &event);
                }
            }
            Ok(Event::CData(event)) => {
                if let Some((_, text)) = open.as_mut() {
                    text.push_fragment(content, &event, &event);
                }
            }
            Ok(Event::GeneralRef(event)) => {
                if let Some((_, text)) = open.as_mut() {
                    let end = reader.buffer_position();
                    text.push_reference(&event, position as usize, end as usize);
                }
            }
            Ok(Event::End(_)) => {
                if depth == 3
                    && let Some((field, text)) = open.take()
                    && let Some(Ok(text)) = text.close()
                {
                    let value = Some(text.into_value());
                    match field {
                        Field::Description => nuspec.description = value,
                        Field::ProjectUrl => nuspec.project_url = value,
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
    nuspec
}
