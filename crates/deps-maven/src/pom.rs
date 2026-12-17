//! Bounded POM parsing shared by the license lookup and the library documentation arm.

use deps_core::MAX_POM_LICENSE_NAME_RAW_CHARS;
use deps_core::xml_bounds::exhausted_with;
use deps_core::xml_text::ElementText;
use quick_xml::Reader;
use quick_xml::events::Event;

/// Most license names kept from one POM.
///
/// (Issue #690; raised from 8 to 64.) Generously above any real-world POM's actual license
/// count (dual-licensing is the practical ceiling) and, more importantly, above what
/// `deps_core::licenses::evaluate`'s `license_policy` check needs: that function scans
/// every entry in the returned `Vec` with no cap of its own, so an 8-entry retention cap
/// could have silently hidden a policy violation carried by a real 9th+ license entry.
/// `deps-core::lsp_helpers::hover`'s separate `MAX_LICENSE_ENTRIES_RENDERED` (8) only
/// truncates hover *rendering* — it says nothing about how many entries diagnostics
/// evaluate, so this constant must not be tied to it. CPU/memory cost on a hostile
/// response is bounded independently by [`MAX_POM_LICENSE_BYTES_SCANNED`], not by this
/// cap.
pub const MAX_POM_LICENSE_ENTRIES: usize = 64;

/// Most bytes of a POM that are read.
///
/// (Issue #690.) A cap on *retained* entries alone doesn't bound CPU, and every
/// attempt to budget by counting a specific event shape instead (a `<name>` text node, a
/// `<name>` `Event::Start`) turned out to be shape-dependent and bypassable: a truly empty
/// `<name></name>` emits no `Event::Text`; a self-closing `<name/>` emits `Event::Empty`,
/// never `Event::Start`; and a `<license>` with no `<name>` child at all — or a flood of
/// unrelated junk elements — emits neither. Each of those consumed **zero** budget under a
/// shape-keyed counter while quick-xml still walked the reader to EOF (measured: a 32 MiB
/// flood of bare `<a/>` elements took ~117 ms with zero counted nodes). A byte-position
/// bound sidesteps this entirely — it advances on *every* event regardless of what it is,
/// so it cannot be starved by omitting one element shape. A real POM's `<licenses>` block
/// (and everything preceding it) is realistically well under this bound; the reader simply
/// stops handing back events once it's exhausted, degrading gracefully to whatever was
/// found so far — acceptable for this best-effort secondary signal (see module docs).
pub const MAX_POM_LICENSE_BYTES_SCANNED: usize = 1024 * 1024;

/// The POM elements whose text [`parse_pom`] reads.
#[derive(Clone, Copy)]
enum PomField {
    LicenseName,
    ParentGroupId,
    ParentArtifactId,
    ParentVersion,
    Description,
    Url,
    ScmUrl,
}

impl PomField {
    fn closes_on(self, tag: &str) -> bool {
        tag == match self {
            Self::LicenseName => "name",
            Self::ParentGroupId => "groupId",
            Self::ParentArtifactId => "artifactId",
            Self::ParentVersion => "version",
            Self::Description => "description",
            Self::Url | Self::ScmUrl => "url",
        }
    }
}

/// The content of one POM that callers read: declared licenses, the `<parent>` coordinate,
/// and the project's own description and links.
///
/// Nothing is inherited from the parent POM: a value declared only there is absent.
///
/// # Examples
///
/// ```
/// use deps_maven::pom::parse_pom;
///
/// let pom = parse_pom(b"<project><url>https://example.com/</url></project>");
/// assert_eq!(pom.url.as_deref(), Some("https://example.com/"));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PomInfo {
    /// Every `<licenses><license><name>`.
    pub licenses: Vec<String>,
    /// The project's own `<description>`.
    pub description: Option<String>,
    /// The project's own `<url>`.
    pub url: Option<String>,
    /// `<scm><url>`.
    pub scm_url: Option<String>,
    /// `("group:artifact", version)` from `<parent><groupId>`/`<artifactId>`/`<version>`,
    /// present only when the POM declares all three.
    pub parent: Option<(String, String)>,
}

/// Extracts every `<licenses><license><name>` text value, and the `<parent>` coordinate
/// if any, from a POM XML document.
///
/// A dependency can declare more than one license (dual-licensed artifacts, e.g. EPL
/// and GPL-with-classpath-exception), so this collects all of them — consistent with
/// every other ecosystem's `license: Vec<String>` shape (spec 010 plan §1 "License
/// shape" decision). Non-UTF-8 or malformed XML degrades to an empty `Vec` and no
/// parent rather than an error.
///
/// The scan stops after [`MAX_POM_LICENSE_BYTES_SCANNED`] bytes, so it is bounded for any
/// input.
#[must_use]
pub fn parse_pom(data: &[u8]) -> PomInfo {
    let Ok(content) = std::str::from_utf8(data) else {
        return PomInfo::default();
    };

    let mut reader = Reader::from_str(content);
    reader.config_mut().trim_text(true);

    let mut licenses = Vec::new();
    let mut in_licenses = false;
    let mut in_license = false;
    // Scoped to `<parent>...</parent>` (via `in_parent`) so the project's own top-level
    // `<groupId>`/`<artifactId>`/`<version>` elements — which every POM also has,
    // outside `<parent>` — are never mistaken for the parent coordinate.
    let mut in_parent = false;
    let mut open: Option<(PomField, ElementText)> = None;
    // Depth of the element being read; the `<project>` root is 1.
    let mut depth = 0_usize;
    let mut in_scm = false;
    let mut description = None;
    let mut url = None;
    let mut scm_url = None;
    let mut parent_group_id = String::new();
    let mut parent_artifact_id = String::new();
    let mut parent_version = String::new();

    loop {
        // Shape-independent budget (impl-critic S1): advances on every event regardless of what
        // it is, so it can't be starved by a document that omits the element a narrower counter
        // watches for.
        if exhausted_with(
            licenses.len(),
            reader.buffer_position(),
            MAX_POM_LICENSE_ENTRIES,
            MAX_POM_LICENSE_BYTES_SCANNED,
        ) {
            break;
        }
        let pos = reader.buffer_position();
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                depth += 1;
                match e.local_name().as_ref() {
                    "scm" if depth == 2 => in_scm = true,
                    "description" if depth == 2 => {
                        open = Some((PomField::Description, ElementText::open()));
                    }
                    "url" if depth == 2 => open = Some((PomField::Url, ElementText::open())),
                    "url" if depth == 3 && in_scm => {
                        open = Some((PomField::ScmUrl, ElementText::open()));
                    }
                    "licenses" => in_licenses = true,
                    "license" if in_licenses => in_license = true,
                    "name" if in_license => {
                        open = Some((PomField::LicenseName, ElementText::open()));
                    }
                    "parent" => in_parent = true,
                    "groupId" if in_parent => {
                        open = Some((PomField::ParentGroupId, ElementText::open()));
                    }
                    "artifactId" if in_parent => {
                        open = Some((PomField::ParentArtifactId, ElementText::open()));
                    }
                    "version" if in_parent => {
                        open = Some((PomField::ParentVersion, ElementText::open()));
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref e)) => {
                if let Some((_, text)) = open.as_mut() {
                    let raw = e.trim();
                    text.push_fragment(content, raw, raw);
                }
            }
            Ok(Event::CData(ref e)) => {
                if let Some((_, text)) = open.as_mut() {
                    let raw = e.trim();
                    text.push_fragment(content, raw, raw);
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                if let Some((_, text)) = open.as_mut() {
                    let end = reader.buffer_position();
                    text.push_reference(e.as_ref(), pos as usize, end as usize);
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                match e.local_name().as_ref() {
                    "scm" => in_scm = false,
                    "licenses" => in_licenses = false,
                    "license" => in_license = false,
                    "parent" => in_parent = false,
                    _ => {}
                }
                if let Some((field, text)) =
                    open.take_if(|(field, _)| field.closes_on(e.local_name().as_ref()))
                    && let Some(Ok(text)) = text.close()
                {
                    let (start, end) = text.span();
                    match field {
                        PomField::LicenseName => {
                            if end.saturating_sub(start) <= MAX_POM_LICENSE_NAME_RAW_CHARS {
                                licenses.push(text.into_value());
                            }
                        }
                        PomField::ParentGroupId => parent_group_id = text.into_value(),
                        PomField::ParentArtifactId => parent_artifact_id = text.into_value(),
                        PomField::ParentVersion => parent_version = text.into_value(),
                        PomField::Description => description = Some(text.into_value()),
                        PomField::Url => url = Some(text.into_value()),
                        PomField::ScmUrl => scm_url = Some(text.into_value()),
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    let parent =
        if parent_group_id.is_empty() || parent_artifact_id.is_empty() || parent_version.is_empty()
        {
            None
        } else {
            Some((
                format!("{parent_group_id}:{parent_artifact_id}"),
                parent_version,
            ))
        };

    PomInfo {
        licenses,
        description,
        url,
        scm_url,
        parent,
    }
}
