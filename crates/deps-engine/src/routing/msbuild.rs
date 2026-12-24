//! MSBuild: the properties that change where `NuGet` restores from, in project files and in the
//! files MSBuild imports for them.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use deps_core::config_trust::may_exist;
use deps_core::fs_probe::{
    BoundedWalk, EntryKind, SymlinkPolicy, WalkLimits, config_ancestors, lexically_normalize,
    read_dir_bounded,
};

use super::follow::{self, Findings, Pull};
use super::xml::{self, Element};
use super::{
    Evidence, MAX_LISTED_ENTRIES, Manifest, Project, RoutingOracle, check_files, files_in,
    unknown_if,
};

const RESTORE_PROPERTIES: [&str; 4] = [
    "RestoreSources",
    "RestoreAdditionalProjectSources",
    "RestoreConfigFile",
    "RestoreRootConfigDirectory",
];

/// The files MSBuild imports by their name from above a project.
const IMPORTED_BY_NAME: [&str; 5] = [
    "Directory.Build.props",
    "Directory.Build.targets",
    "Directory.Packages.props",
    "Directory.Solution.props",
    "Directory.Solution.targets",
];

/// The response files read from a project's or solution's directory; only the second is also
/// looked for further up, but a solution above can be what is built.
const RESPONSE_FILES: [&str; 2] = ["Directory.Build.rsp", "MSBuild.rsp"];

/// The properties naming the directory the `<project>.*.props` and `.targets` files are
/// imported from, or the one that directory is derived from.
const EXTENSION_PROPERTIES: [&str; 3] = [
    "MSBuildProjectExtensionsPath",
    "BaseIntermediateOutputPath",
    ARTIFACTS_PATH,
];

const ARTIFACTS_PATH: &str = "ArtifactsPath";

/// Moves that directory below `artifacts`.
const USE_ARTIFACTS: &str = "UseArtifactsOutput";

/// Where that directory is by default, and below [`ARTIFACTS_PATH`].
const INTERMEDIATE_DIRECTORY: &str = "obj";

/// The properties whose value MSBuild, NuGet or a language's targets import, beside the
/// `CustomBefore*` and `CustomAfter*` families.
const IMPORT_HOOKS: [&str; 28] = [
    "DirectoryPackagesPropsPath",
    "DirectoryBuildPropsPath",
    "DirectoryBuildTargetsPath",
    "LanguageTargets",
    "CommonTargetsPath",
    "CSharpTargetsPath",
    "CSharpCoreTargetsPath",
    "CSharpDesignTimeTargetsPath",
    "VisualBasicTargetsPath",
    "FSharpTargetsPath",
    "CodeAnalysisTargets",
    "ReportingServicesTargets",
    "MsTestToolsTargets",
    "MsAppxPackageTargets",
    "NuGetPropsFile",
    "NuGetRestoreTargets",
    "NuGetBuildTasksPackTargets",
    "AlternateCommonProps",
    "AfterMicrosoftNETSdkProps",
    "BeforeMicrosoftNETSdkTargets",
    "AfterMicrosoftNETSdkTargets",
    "BeforeTargetFrameworkInferenceTargets",
    "AfterTargetFrameworkInferenceTargets",
    "ILCompilerTargetsPath",
    "ILLinkTargetsPath",
    "CrossGenTargetsPath",
    "VisualBasicCoreTargetsPath",
    "VisualBasicDesignTimeTargetsPath",
];

const HOOK_FAMILIES: [&str; 2] = ["CustomBefore", "CustomAfter"];

/// Lowercased reserved properties whose value is never a path: nothing can give them another.
const RESERVED_NAMES: [&str; 4] = [
    "msbuildprojectname",
    "msbuildprojectextension",
    "msbuildtoolsversion",
    "msbuildruntimetype",
];

/// The properties naming where the imports shipped with MSBuild are.
const TOOL_PATHS: [&str; 6] = [
    "MSBuildToolsPath",
    "MSBuildBinPath",
    "MSBuildExtensionsPath",
    "MSBuildExtensionsPath32",
    "MSBuildExtensionsPath64",
    "VSToolsPath",
];

/// The properties that, set elsewhere, move imports of the toolset that are not read.
const OTHER_TOOL_PROPERTIES: [&str; 2] = ["VisualStudioVersion", "MSBuildUserExtensionsPath"];

/// The versions a toolset path may hold further down.
const TOOL_VERSIONS: [&str; 2] = ["$(MSBuildToolsVersion)", "$(VisualStudioVersion)"];

/// What a path means to be written from the directory of the file holding it.
const THIS_DIRECTORY: &str = "$(MSBuildThisFileDirectory)";

const PROJECT_DIRECTORY: &str = "$(MSBuildProjectDirectory)";

const FUNCTION: &str = "$([MSBuild]::";

const COMBINE: &str = "$([System.IO.Path]::Combine(";

/// Most directories listed, and most project directories judged, below a manifest that no
/// single project owns.
const MAX_DIRECTORIES: usize = 4096;
const MAX_PROJECTS: usize = 512;
/// Most directory trees listed in one evaluation.
const MAX_LISTINGS: usize = 64;
/// Endings of the names of properties the SDK derives from paths a project sets.
const PATH_SUFFIXES: [&str; 2] = ["path", "dir"];

/// What MSBuild would evaluate in a path: properties, items, escapes and wildcards.
const EVALUATED: [char; 6] = ['$', '@', '%', '*', '?', ';'];

/// Whether an import whose file name takes a property is judged yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Reads every file reachable without such an import, and every property assigned in them.
    Collect,
    /// Judges every file such an import can mean.
    Judge,
}

/// What the files read say about the properties an import's file name takes.
#[derive(Debug, Default)]
struct Properties {
    /// The values assigned in the files of the first pass, by lowercased name.
    assigned: HashMap<String, HashSet<String>>,
    collected: HashSet<PathBuf>,
    /// The names assigned in files first read in the second pass.
    late: HashSet<String>,
    /// The names file names take, lowercased.
    used: BTreeSet<String>,
    /// Whether the first pass left an import for the second.
    deferred: bool,
}

struct Reader<'a> {
    /// The directory of the project the imports are evaluated for: the `Directory.*` files
    /// there and above are judged by name.
    project: &'a Path,
    /// Set once an import depends on `project`.
    asks_project: &'a Cell<bool>,
    pass: Pass,
    properties: &'a RefCell<Properties>,
    listings: &'a Listings,
}

pub(super) fn evidence(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let environment = environment(oracle);
    if environment != Evidence::Default {
        return environment;
    }
    // A project file is built from its own directory; any other manifest is shared by
    // projects that can be anywhere in the workspace.
    let owned = project.manifest_named
        && project
            .manifests
            .iter()
            .all(|manifest| is_project_file(manifest.file_name()));
    let listings = Listings::default();
    let found = Build {
        oracle,
        dir: &project.dir,
        manifests: &project.manifests,
        beside: is_project_file,
        listings: &listings,
    }
    .evidence(owned);
    match found {
        Judged::Evidence(evidence) => evidence,
        Judged::PerProject => {
            let directories = match project_directories(&listings, &oracle.root) {
                Ok(directories) if !directories.is_empty() => directories,
                Ok(_) => return Evidence::Unknown,
                Err(unknown) => return unknown,
            };
            Evidence::first(directories.iter().map(|dir| {
                let build = Build {
                    oracle,
                    dir,
                    manifests: &project.manifests,
                    beside: is_built_file,
                    listings: &listings,
                };
                match build.evidence(true) {
                    Judged::Evidence(evidence) => evidence,
                    Judged::PerProject => Evidence::Unknown,
                }
            }))
        }
    }
}

/// What the files of one build say.
enum Judged {
    Evidence(Evidence),
    /// An import depends on the project, and none is given.
    PerProject,
}

/// The files read to build the projects of one directory.
struct Build<'a> {
    oracle: &'a RoutingOracle,
    dir: &'a Path,
    manifests: &'a [Manifest],
    /// Which files beside `dir`'s manifests are projects.
    beside: fn(&str) -> bool,
    listings: &'a Listings,
}

impl Build<'_> {
    /// `owned` says that `dir` is the directory of the project.
    fn evidence(&self, owned: bool) -> Judged {
        // MSBuild imports `app.csproj.user` with `app.csproj`, and a manifest such as
        // `Directory.Packages.props` is restored by the projects beside it.
        let beside = match files_in(self.dir, |name| {
            (self.beside)(name.strip_suffix(".user").unwrap_or(name))
        }) {
            Ok(files) => files,
            Err(unknown) => return Judged::Evidence(unknown),
        };
        let above = |name: &'static str| config_ancestors(self.dir).map(move |dir| dir.join(name));
        let responses = || RESPONSE_FILES.into_iter().flat_map(above);
        // Checked in by hand beside what restore generates there.
        let extensions =
            match files_in(&self.dir.join(INTERMEDIATE_DIRECTORY), is_project_extension) {
                Ok(files) => files,
                Err(unknown) => return Judged::Evidence(unknown),
            };
        let response = check_files(responses(), response_file);
        if response != Evidence::Default {
            return Judged::Evidence(response);
        }
        let properties = RefCell::new(Properties::default());
        let asks_project = Cell::new(false);
        let walk = |pass: Pass| {
            let reader = Reader {
                project: self.dir,
                asks_project: &asks_project,
                pass,
                properties: &properties,
                listings: self.listings,
            };
            let read = |path: &Path, content: &str| reader.project_file(path, content);
            let imported = IMPORTED_BY_NAME.into_iter().flat_map(above);
            Evidence::first(
                self.manifests
                    .iter()
                    .map(|manifest| {
                        follow::text(self.oracle, &manifest.path, &manifest.content, read)
                    })
                    .chain(
                        beside
                            .iter()
                            .chain(&extensions)
                            .cloned()
                            .chain(imported)
                            // A named manifest's text stands for its file, which may be older.
                            .filter(|path| self.manifests.iter().all(|named| named.path != *path))
                            .map(|path| follow::file(self.oracle, &path, read)),
                    ),
            )
        };
        let collected = walk(Pass::Collect);
        let deferred = properties.borrow().deferred;
        if !owned && collected != Evidence::Rerouted && (asks_project.get() || deferred) {
            return Judged::PerProject;
        }
        if collected != Evidence::Default || !deferred {
            return Judged::Evidence(collected);
        }
        let judged = walk(Pass::Judge);
        if judged != Evidence::Default {
            return Judged::Evidence(judged);
        }
        let properties = properties.borrow();
        // A response file can assign any property on the command line.
        let response = check_files(responses(), |content| {
            let content = response_arguments(content);
            unknown_if(properties.used.iter().any(|name| content.contains(name)))
        });
        Judged::Evidence(Evidence::first([properties.verdict(self.oracle), response]))
    }
}

/// Whether `name` is a file `MSBuild` builds as a project, or the user file imported with one.
fn is_built_file(name: &str) -> bool {
    let name = name.strip_suffix(".user").unwrap_or(name);
    Path::new(name).extension().is_some_and(|extension| {
        let extension = extension.to_string_lossy().to_ascii_lowercase();
        // Xcode's project file is not one.
        extension.ends_with("proj") && extension != "pbxproj"
    })
}

/// An absolute directory in its lexically normal form, so that one directory is listed once
/// however it is written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NormalDir(PathBuf);

impl NormalDir {
    /// `None` for a relative path, and where the normal form names another directory than
    /// `written`: `p1/..` is not what holds `p1` when `p1` is a link.
    fn new(written: &Path) -> Option<Self> {
        let normal = lexically_normalize(written)?;
        if normal != written {
            match (
                std::fs::canonicalize(written),
                std::fs::canonicalize(&normal),
            ) {
                (Ok(physical), Ok(named)) if physical == named => {}
                // Nothing is there either way, which is judged as a missing directory.
                (Err(_), Err(_)) => {}
                _ => return None,
            }
        }
        Some(Self(normal))
    }
}

/// The files at or below each directory one evaluation has listed.
#[derive(Default)]
struct Listings(RefCell<HashMap<NormalDir, Listing>>);

/// Every file of a directory tree, or why it cannot be told.
type Listing = Result<Rc<[PathBuf]>, Evidence>;

impl Listings {
    /// The tree at `dir`, walked the first time it is asked for.
    fn below(&self, dir: &NormalDir) -> Listing {
        let mut held = self.0.borrow_mut();
        if let Some(listing) = held.get(dir) {
            return listing.clone();
        }
        if held.len() >= MAX_LISTINGS {
            return Err(Evidence::Unknown);
        }
        let listing = files_below(&dir.0).map(Rc::from);
        held.insert(dir.clone(), listing.clone());
        listing
    }
}

/// Every file at or below `dir`.
fn files_below(dir: &Path) -> Result<Vec<PathBuf>, Evidence> {
    let limits = WalkLimits {
        max_directories: MAX_DIRECTORIES,
        max_entries_per_directory: MAX_LISTED_ENTRIES,
    };
    let mut walk = BoundedWalk::new(dir.to_path_buf(), (), limits, SymlinkPolicy::PassThrough);
    let mut found = Vec::new();
    while let Some(visit) = walk.next_directory() {
        for entry in visit.entries {
            match entry.kind {
                EntryKind::Directory if entry.name == ".git" => {}
                EntryKind::Directory => walk.descend(entry.path, ()),
                EntryKind::Symlink if entry.path.is_dir() => walk.record_symlink(&entry.path),
                _ => found.push(entry.path),
            }
        }
    }
    if walk.finish().is_empty() {
        Ok(found)
    } else {
        Err(Evidence::Unknown)
    }
}

fn is_false(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("false")
}

fn name_of(file: &Path) -> Option<&str> {
    file.file_name().and_then(|name| name.to_str())
}

/// The directories at or below `root` holding a project.
fn project_directories(listings: &Listings, root: &Path) -> Result<BTreeSet<PathBuf>, Evidence> {
    let root = NormalDir::new(root).ok_or(Evidence::Unknown)?;
    let found: BTreeSet<PathBuf> = listings
        .below(&root)?
        .iter()
        .filter(|file| name_of(file).is_some_and(is_built_file))
        .filter_map(|file| file.parent().map(Path::to_path_buf))
        .collect();
    if found.len() <= MAX_PROJECTS {
        Ok(found)
    } else {
        Err(Evidence::Unknown)
    }
}

/// Whether `name` is a file the build of a project imports from its extensions directory, other
/// than one restore writes and overwrites itself.
fn is_project_extension(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".props")
        .or_else(|| name.strip_suffix(".targets"))
        .is_some_and(|stem| stem.contains("proj.") && !stem.ends_with(".nuget.g"))
}

fn is_extension_property(name: &str) -> bool {
    EXTENSION_PROPERTIES
        .iter()
        .any(|property| name.eq_ignore_ascii_case(property))
}

/// Whether a property assigned by a task's `<Output>` is one whose value must be read.
fn is_followed(name: &str) -> bool {
    is_hook(name) || is_extension_property(name) || name.eq_ignore_ascii_case(USE_ARTIFACTS)
}

/// The restore properties, import hooks and tool paths set in the environment: every variable
/// is an MSBuild property, whatever its case.
fn environment(oracle: &RoutingOracle) -> Evidence {
    let names = oracle.var_names("");
    Evidence::first(names.iter().map(|name| {
        if is_restore_property(name) {
            Evidence::Rerouted
        } else if is_hook(name) {
            Evidence::Unknown
        } else if is_extension_property(name) {
            oracle
                .var(name)
                .map_or_else(|unknown| unknown, |value| unknown_if(value.is_some()))
        } else if name.eq_ignore_ascii_case(USE_ARTIFACTS) {
            oracle.var(name).map_or_else(
                |unknown| unknown,
                |value| unknown_if(value.is_some_and(|value| !is_false(&value))),
            )
        } else if is_tool_property(name) {
            oracle.var(name).map_or_else(
                |unknown| unknown,
                |value| unknown_if(value.is_some_and(|value| moves_tools(name, &value))),
            )
        } else {
            Evidence::Default
        }
    }))
}

impl Properties {
    /// Records what the file at `path` assigns, as `late` when the second pass is the first to
    /// read it.
    fn record(&mut self, path: &Path, document: &Element, late: bool) {
        if !late {
            self.collected.insert(path.to_path_buf());
        }
        let assigned = assigned_elements(document)
            .map(|element| (element.name.as_str(), element.text()))
            // A task's output is not a written value.
            .chain(
                document
                    .descendants()
                    .filter_map(output_property)
                    .map(|name| (name, "$")),
            );
        for (name, value) in assigned {
            let name = name.to_ascii_lowercase();
            if late {
                self.late.insert(name);
            } else {
                self.assigned
                    .entry(name)
                    .or_default()
                    .insert(value.to_string());
            }
        }
    }

    /// Whether every property an import's file name takes can only hold a plain file name.
    fn verdict(&self, oracle: &RoutingOracle) -> Evidence {
        let environment: HashSet<String> = oracle
            .var_names("")
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let plain = |value: &String| {
            !value.contains(EVALUATED) && !value.contains(['/', '\\']) && value != ".."
        };
        unknown_if(
            self.used
                .iter()
                .filter(|name| !RESERVED_NAMES.contains(&name.as_str()))
                .any(|name| {
                    // Such a value can climb out of the judged files.
                    PATH_SUFFIXES.iter().any(|end| name.ends_with(end))
                        || environment.contains(name)
                        || self.late.contains(name)
                        || self
                            .assigned
                            .get(name)
                            .is_some_and(|values| !values.iter().all(plain))
                }),
        )
    }
}

/// Whether `name` is a C#, F# or Visual Basic project file.
fn is_project_file(name: &str) -> bool {
    Path::new(name).extension().is_some_and(|extension| {
        ["csproj", "fsproj", "vbproj"]
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

fn is_hook(name: &str) -> bool {
    IMPORT_HOOKS
        .iter()
        .any(|hook| name.eq_ignore_ascii_case(hook))
        || HOOK_FAMILIES
            .iter()
            .any(|family| after_prefix(name, family).is_some())
}

/// What follows `prefix`, compared ignoring ASCII case.
fn after_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn is_tool_property(name: &str) -> bool {
    TOOL_PATHS
        .iter()
        .chain(&OTHER_TOOL_PROPERTIES)
        .any(|known| name.eq_ignore_ascii_case(known))
}

fn is_restore_property(name: &str) -> bool {
    RESTORE_PROPERTIES
        .iter()
        .any(|property| name.eq_ignore_ascii_case(property))
}

/// The lines of a response file holding arguments, lowercased: `MSBuild` skips a comment line.
fn response_arguments(content: &str) -> String {
    content
        .split(['\n', '\r'])
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase()
}

/// Command-line arguments every build below the file gets: a restore property, an import hook,
/// a tool path, or another response file.
fn response_file(content: &str) -> Evidence {
    let content = response_arguments(content);
    let names = |known: &[&str]| {
        known
            .iter()
            .any(|name| content.contains(&name.to_ascii_lowercase()))
    };
    if names(&RESTORE_PROPERTIES) {
        return Evidence::Rerouted;
    }
    let includes_another = content
        .split_whitespace()
        .any(|argument| argument.trim_start_matches(['"', '\'']).starts_with('@'));
    unknown_if(
        includes_another
            || [
                &IMPORT_HOOKS[..],
                &HOOK_FAMILIES,
                &TOOL_PATHS,
                &OTHER_TOOL_PROPERTIES,
                &EXTENSION_PROPERTIES,
                &[USE_ARTIFACTS],
            ]
            .into_iter()
            .any(names),
    )
}

impl Reader<'_> {
    fn project_file(&self, path: &Path, content: &str) -> Findings {
        let Some(document) = xml::parse(content) else {
            return Findings {
                own: Evidence::Unknown,
                pulls: Vec::new(),
            };
        };
        self.assignments(path, &document);
        let own = document.descendants().map(|element| {
            if is_restore_property(&element.name) {
                Evidence::Rerouted
            } else {
                unknown_if(
                    moves_tools(&element.name, element.text())
                        || output_property(element).is_some_and(is_followed),
                )
            }
        });
        let imports = document
            .descendants()
            .filter(|element| element.name == "Import")
            .filter_map(|element| {
                let written = element.attribute("Project")?;
                // With `Sdk`, the path is read from the SDK's own directory.
                if element.attribute("Sdk").is_some() {
                    return (!stays_below(written)).then_some(Pull::Unread);
                }
                self.import(path, written, exists_guard(element, written))
            });
        // A hook's value is a file MSBuild imports.
        let hooked = assigned_elements(&document)
            .filter(|element| is_hook(&element.name) && !element.text().is_empty())
            .filter_map(|element| self.import(path, element.text(), false));
        let extensions = assigned_elements(&document)
            .flat_map(|element| self.extension_imports(path, &element.name, element.text()));
        Findings {
            own: Evidence::first(own),
            pulls: imports.chain(hooked).chain(extensions).collect(),
        }
    }

    /// What the build imports from the extensions directory once the file `from` sets
    /// `property` to `value`.
    fn extension_imports(&self, from: &Path, property: &str, value: &str) -> Vec<Pull> {
        let value = value.trim();
        if property.eq_ignore_ascii_case(USE_ARTIFACTS) {
            if value.is_empty() || is_false(value) {
                return Vec::new();
            }
            // `artifacts` is beside the `Directory.Build.props` above the project, or in it.
            self.asks_project.set(true);
            let project = self.project;
            return config_ancestors(project)
                .filter(|dir| *dir == project || may_exist(&dir.join("Directory.Build.props")))
                .filter_map(|dir| {
                    let below = dir.join("artifacts").join(INTERMEDIATE_DIRECTORY);
                    self.extension_files(&below, Depth::Below)
                })
                .collect();
        }
        if !is_extension_property(property) || value.is_empty() {
            return Vec::new();
        }
        // One of these set to another is judged where that one is assigned.
        let referred = value.trim_end_matches(['/', '\\']);
        if EXTENSION_PROPERTIES
            .iter()
            .any(|other| referred.eq_ignore_ascii_case(&format!("$({other})")))
        {
            return Vec::new();
        }
        let Some((mut dir, mut depth)) = self.written_directory(from, value) else {
            return vec![Pull::Unread];
        };
        // The artifacts layout keeps the files in a directory for each project below `obj`.
        if property.eq_ignore_ascii_case(ARTIFACTS_PATH) {
            if depth == Depth::Itself {
                dir.push(INTERMEDIATE_DIRECTORY);
            }
            depth = Depth::Below;
        }
        self.extension_files(&dir, depth).into_iter().collect()
    }

    /// The directory a property set to `value` in the file `from` names, as far as it is
    /// written out, `None` when that cannot be told. A relative one is read from the project.
    fn written_directory(&self, from: &Path, value: &str) -> Option<(PathBuf, Depth)> {
        let from = from.parent()?;
        let from_file = after_prefix(value, THIS_DIRECTORY).is_some() || value.starts_with("$([");
        let relative_to = if from_file { from } else { self.project };
        if mentions(value, PROJECT_DIRECTORY)
            || (!value.starts_with("$(") && !Path::new(value).is_absolute())
        {
            self.asks_project.set(true);
        }
        let Expanded::Under(base, rest) = expand(value, relative_to, self.project) else {
            return None;
        };
        // A share or a drive of another system is nowhere to be looked at.
        if rest.starts_with("//") || (rest.contains(':') && !Path::new(&rest).is_absolute()) {
            return None;
        }
        let parts: Vec<&str> = rest.split('/').collect();
        let written = parts
            .iter()
            .position(|part| part.contains('$'))
            .unwrap_or(parts.len());
        let (written, computed) = parts.split_at(written);
        // A reserved name is one path component, so what follows stays below what is written.
        let stays_below = computed.iter().all(|part| {
            *part != ".." && without_reserved(part).is_some_and(|part| !part.contains(EVALUATED))
        });
        if !stays_below || written.iter().any(|part| part.contains(EVALUATED)) {
            return None;
        }
        let depth = if computed.is_empty() {
            Depth::Itself
        } else {
            Depth::Below
        };
        Some((base.join(written.join("/")), depth))
    }

    /// The pull of the extension files at `dir`, `None` when there are none.
    fn extension_files(&self, dir: &Path, depth: Depth) -> Option<Pull> {
        let Some(dir) = NormalDir::new(dir) else {
            return Some(Pull::Unread);
        };
        if surely_missing(&dir.0) {
            return None;
        }
        let found = match depth {
            Depth::Itself => files_in(&dir.0, is_project_extension),
            Depth::Below => self.listings.below(&dir).map(|files| {
                files
                    .iter()
                    .filter(|file| name_of(file).is_some_and(is_project_extension))
                    .cloned()
                    .collect()
            }),
        };
        match found {
            Ok(files) if files.is_empty() => None,
            Ok(files) => Some(Pull::Local(files)),
            Err(_) => Some(Pull::Unread),
        }
    }

    /// Records the properties the file at `path` assigns.
    fn assignments(&self, path: &Path, document: &Element) {
        let mut properties = self.properties.borrow_mut();
        let late = self.pass == Pass::Judge && !properties.collected.contains(path);
        if self.pass == Pass::Collect || late {
            properties.record(path, document, late);
        }
    }

    /// The file an import of `written` in the file `from` pulls in, `None` for one that needs no
    /// reading: a stock one of the toolset, a chained `Directory.*` file, judged by name, or a
    /// missing file of an import `guarded` by that very file being there.
    fn import(&self, from: &Path, written: &str, guarded: bool) -> Option<Pull> {
        // MSBuild trims what it imports.
        let written = written.trim();
        if let Some(rest) = below_tool_path(written) {
            return (!stays_below(rest)).then_some(Pull::Unread);
        }
        let from = from.parent()?;
        if mentions(written, PROJECT_DIRECTORY) {
            self.asks_project.set(true);
        }
        let (base, rest) = match expand(written, from, self.project) {
            Expanded::Under(base, rest) => (base, rest),
            Expanded::Found(file) => {
                let by_name = file
                    .file_name()
                    .is_some_and(|name| IMPORTED_BY_NAME.iter().any(|known| name == *known));
                let judged = file
                    .parent()
                    .is_some_and(|dir| self.project.starts_with(dir));
                return (!(by_name && judged)).then(|| Pull::Local(vec![file]));
            }
            Expanded::Nothing => return None,
            Expanded::Unknown => return Some(Pull::Unread),
        };
        let (dir, name) = rest.rsplit_once('/').unwrap_or(("", &rest));
        if dir.contains(EVALUATED) {
            return Some(Pull::Unread);
        }
        // A rest written as an absolute path replaces `base`.
        let file = base.join(&rest);
        if !name.contains(EVALUATED) {
            if guarded && surely_missing(&file) {
                return None;
            }
            // Where `Path.Combine` leads is no restored package.
            if after_prefix(written, COMBINE).is_some() {
                return Some(Pull::Local(vec![file]));
            }
            return Some(if into_a_package(&rest) {
                Pull::Restored(file)
            } else {
                Pull::Local(vec![file])
            });
        }
        let (Some(pattern), Some(dir)) = (FileName::parse(name), file.parent()) else {
            return Some(Pull::Unread);
        };
        let mut properties = self.properties.borrow_mut();
        if self.pass == Pass::Collect {
            properties.deferred = true;
            return None;
        }
        properties.used.extend(pattern.properties.iter().cloned());
        let Some(dir) = NormalDir::new(dir) else {
            return Some(Pull::Unread);
        };
        let reserved = pattern
            .properties
            .iter()
            .all(|name| RESERVED_NAMES.contains(&name.as_str()));
        let found = if reserved {
            files_in(&dir.0, |name| pattern.matches(name))
        } else if rest.starts_with("$(") && rest == written.replace('\\', "/") {
            // Nothing is written before the property, which may hold a whole directory.
            return Some(Pull::Unread);
        } else {
            // The toolset may set the property to a path, which then leads below `dir`.
            self.listings.below(&dir).map(|files| {
                let matches = |file: &&PathBuf| {
                    name_of(file).is_some_and(|name| {
                        if file.parent() == Some(dir.0.as_path()) {
                            pattern.matches(name)
                        } else {
                            name.to_ascii_lowercase().ends_with(&pattern.suffix)
                        }
                    })
                };
                files.iter().filter(matches).cloned().collect()
            })
        };
        match found {
            Ok(files)
                if files.is_empty() && guarded && (dir.0.is_dir() || surely_missing(&dir.0)) =>
            {
                None
            }
            // No match is an empty list of places, which cannot be judged.
            Ok(files) => Some(Pull::Local(files)),
            Err(_) => Some(Pull::Unread),
        }
    }
}

/// Which directories hold the files of a moved extensions directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Depth {
    /// The one written out.
    Itself,
    /// Any at or below it, where the rest of the path is a property's value.
    Below,
}

/// `part` of a path without its references to reserved properties, `None` when it holds any
/// other property.
fn without_reserved(part: &str) -> Option<String> {
    let mut rest = part;
    let mut written = String::new();
    while let Some((before, reference)) = rest.split_once("$(") {
        let (property, after) = reference.split_once(')')?;
        let reserved = property.eq_ignore_ascii_case("MSBuildProjectFile")
            || RESERVED_NAMES
                .iter()
                .any(|name| property.eq_ignore_ascii_case(name));
        if !reserved {
            return None;
        }
        written.push_str(before);
        rest = after;
    }
    written.push_str(rest);
    Some(written)
}

/// Whether the `Condition` of the import is exactly that the imported file exists.
fn exists_guard(element: &Element, written: &str) -> bool {
    let argument = element
        .attribute("Condition")
        .and_then(|condition| after_prefix(condition.trim(), "Exists"))
        .and_then(|call| call.trim().strip_prefix('('))
        .and_then(|call| call.strip_suffix(')'))
        .and_then(|call| call.trim().strip_prefix('\''))
        .and_then(|call| call.strip_suffix('\''));
    // Both are trimmed by MSBuild before they are used.
    let written = written.trim();
    // XML turns a line break written in an attribute into a space, which is not done here.
    !written.contains(|c: char| c == '\'' || c.is_control())
        && argument.is_some_and(|path| path.trim().replace('\\', "/") == written.replace('\\', "/"))
}

/// Whether nothing is at `path`, not even under another letter case on the way.
fn surely_missing(path: &Path) -> bool {
    let Some(path) = lexically_normalize(path) else {
        return false;
    };
    if may_exist(&path) {
        return false;
    }
    let mut missing = path.as_path();
    while let Some(parent) = missing.parent() {
        if may_exist(parent) {
            let Some(name) = missing.file_name().and_then(std::ffi::OsStr::to_str) else {
                return false;
            };
            let name = name.to_lowercase();
            let (entries, gaps) = read_dir_bounded(parent, MAX_LISTED_ENTRIES).split(parent);
            return gaps.is_empty()
                && entries.iter().all(|entry| {
                    entry
                        .name
                        .to_str()
                        .is_some_and(|entry| entry.to_lowercase() != name)
                });
        }
        missing = parent;
    }
    false
}

/// Whether `text` holds `property`, whatever its case.
fn mentions(text: &str, property: &str) -> bool {
    text.to_ascii_lowercase()
        .contains(&property.to_ascii_lowercase())
}

/// The elements that assign a property.
fn assigned_elements(document: &Element) -> impl Iterator<Item = &Element> {
    document
        .descendants()
        .filter(|element| element.name == "PropertyGroup")
        .flat_map(|group| &group.children)
}

/// The property a task's `<Output>` assigns.
fn output_property(element: &Element) -> Option<&str> {
    (element.name == "Output")
        .then(|| element.attribute("PropertyName"))
        .flatten()
}

/// Whether the property `name` set to `value` points a tool path, whose imports are not read,
/// somewhere else.
fn moves_tools(name: &str, value: &str) -> bool {
    let value = value.trim();
    if name.eq_ignore_ascii_case("VisualStudioVersion") {
        !value.chars().all(|c| c.is_ascii_digit() || c == '.')
    } else {
        is_tool_property(name) && !below_tool_path(value).is_some_and(stays_below)
    }
}

/// What follows the tool path `path` starts with.
fn below_tool_path(path: &str) -> Option<&str> {
    let (property, rest) = path.strip_prefix("$(")?.split_once(')')?;
    TOOL_PATHS
        .iter()
        .any(|known| property.eq_ignore_ascii_case(known))
        .then_some(rest)
}

/// Whether `rest` of a tool path stays below it: it climbs nowhere, names no second file and
/// takes nothing but a version from a property.
fn stays_below(rest: &str) -> bool {
    let rest = TOOL_VERSIONS
        .iter()
        .fold(rest.to_string(), |rest, version| rest.replace(version, ""));
    !rest.contains(['$', '@', '%', ';'])
        && !rest.replace('\\', "/").split('/').any(|part| part == "..")
}

/// A path with what says where it starts evaluated.
enum Expanded {
    /// The rest of the path, with `/` separators, and the directory it is read from.
    Under(PathBuf, String),
    /// A function found the file itself.
    Found(PathBuf),
    /// A chaining import with no file above to chain to.
    Nothing,
    Unknown,
}

/// Evaluates the leading property or function of `path`, written in a file of the directory
/// `from` for the project in `project`. Both are reserved, so nothing can give them another
/// value.
fn expand(path: &str, from: &Path, project: &Path) -> Expanded {
    let under = |base: &Path, rest: &str| {
        let rest = rest.replace('\\', "/");
        Expanded::Under(base.to_path_buf(), rest.trim_start_matches('/').to_string())
    };
    // `$(MSBuildProjectDirectory)` has no trailing separator, unlike the file's directory.
    let separated = |rest: &str| rest.is_empty() || rest.starts_with(['/', '\\']);
    if let Some(rest) = after_prefix(path, THIS_DIRECTORY) {
        return under(from, rest);
    }
    if let Some(rest) = after_prefix(path, PROJECT_DIRECTORY) {
        return if separated(rest) {
            under(project, rest)
        } else {
            Expanded::Unknown
        };
    }
    if after_prefix(path, COMBINE).is_some() {
        return combine(path, from, project);
    }
    let Some(call) = after_prefix(path, FUNCTION) else {
        return Expanded::Under(from.to_path_buf(), path.replace('\\', "/"));
    };
    let Some((function, arguments, rest)) = split_call(call) else {
        return Expanded::Unknown;
    };
    let (name, start) = match (function, arguments.as_slice()) {
        (function, [start, name])
            if function.eq_ignore_ascii_case("GetDirectoryNameOfFileAbove") =>
        {
            (*name, *start)
        }
        (function, [name]) if function.eq_ignore_ascii_case("GetPathOfFileAbove") => {
            (*name, THIS_DIRECTORY)
        }
        (function, [name, start]) if function.eq_ignore_ascii_case("GetPathOfFileAbove") => {
            (*name, *start)
        }
        _ => return Expanded::Unknown,
    };
    let start = [THIS_DIRECTORY, PROJECT_DIRECTORY]
        .iter()
        .find_map(|property| after_prefix(start, property).map(|rest| (*property, rest)))
        .and_then(|(property, rest)| {
            let base = if property == THIS_DIRECTORY {
                from
            } else {
                project
            };
            let rest = rest.replace('\\', "/");
            (!rest.contains(EVALUATED))
                .then(|| lexically_normalize(&base.join(rest.trim_start_matches('/'))))
                .flatten()
        });
    let Some(start) = start else {
        return Expanded::Unknown;
    };
    if name.contains(EVALUATED) || name.contains(['/', '\\']) {
        return Expanded::Unknown;
    }
    let found = config_ancestors(&start)
        .map(|dir| dir.join(name))
        .find(|file| may_exist(file));
    let file_itself = function.eq_ignore_ascii_case("GetPathOfFileAbove");
    match found {
        Some(file) if file_itself && rest.is_empty() => Expanded::Found(file),
        Some(file) if !file_itself && separated(rest) && !rest.is_empty() => file
            .parent()
            .map_or(Expanded::Unknown, |dir| under(dir, rest)),
        None if file_itself
            && rest.is_empty()
            && IMPORTED_BY_NAME
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known)) =>
        {
            Expanded::Nothing
        }
        _ => Expanded::Unknown,
    }
}

/// Evaluates a whole path that is `Path.Combine` of a reserved directory and written-out
/// relative parts.
fn combine(path: &str, from: &Path, project: &Path) -> Expanded {
    let parts = after_prefix(path, COMBINE)
        .and_then(|call| call.strip_suffix("))"))
        .and_then(|call| {
            call.split(',')
                .map(|argument| literal(argument.trim()))
                .collect::<Option<Vec<_>>>()
        });
    let Some((start, parts)) = parts.as_deref().and_then(<[_]>::split_first) else {
        return Expanded::Unknown;
    };
    let base = if start.eq_ignore_ascii_case(THIS_DIRECTORY) {
        from
    } else if start.eq_ignore_ascii_case(PROJECT_DIRECTORY) {
        project
    } else {
        return Expanded::Unknown;
    };
    // A rooted part replaces those before it.
    let unclear = |part: &&str| {
        part.is_empty()
            || part.starts_with(['/', '\\'])
            || part.contains(EVALUATED)
            || part.contains([':', '(', ')'])
    };
    if parts.is_empty() || parts.iter().any(unclear) {
        return Expanded::Unknown;
    }
    Expanded::Under(base.to_path_buf(), parts.join("/").replace('\\', "/"))
}

/// A function argument without the quotes around it, `None` when they are not a plain pair.
fn literal(argument: &str) -> Option<&str> {
    const QUOTES: [char; 3] = ['\'', '"', '`'];
    let inner = QUOTES
        .iter()
        .find_map(|quote| argument.strip_prefix(*quote)?.strip_suffix(*quote))
        .unwrap_or(argument);
    (!inner.contains(QUOTES)).then_some(inner)
}

/// The name, unquoted arguments and what follows of `Name(a, b))rest`.
fn split_call(call: &str) -> Option<(&str, Vec<&str>, &str)> {
    let (function, tail) = call.split_once('(')?;
    let mut depth = 0_usize;
    let mut from = 0;
    let mut arguments = Vec::new();
    for (at, c) in tail.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' | ',' if depth == 0 => {
                let argument = tail.get(from..at)?.trim();
                arguments.push(argument.trim_matches(['\'', '"', '`']));
                from = at + 1;
                if c == ')' {
                    let rest = tail.get(from..)?.trim_start().strip_prefix(')')?;
                    return Some((function.trim(), arguments, rest));
                }
            }
            _ => {}
        }
    }
    None
}

/// A file name that takes properties, as far as it is written out.
struct FileName {
    /// Lowercased.
    prefix: String,
    /// Lowercased.
    suffix: String,
    /// Lowercased.
    properties: Vec<String>,
}

impl FileName {
    /// `None` unless `name` is literal text around simple `$(Property)` references, with some
    /// of it written at an end.
    fn parse(name: &str) -> Option<Self> {
        let (prefix, mut rest) = name.split_once("$(")?;
        let mut properties = Vec::new();
        let suffix = loop {
            let (property, tail) = rest.split_once(')')?;
            if property.is_empty()
                || !property
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return None;
            }
            properties.push(property.to_ascii_lowercase());
            match tail.split_once("$(") {
                Some((between, next)) if !between.contains(EVALUATED) => rest = next,
                Some(_) => return None,
                None => break tail,
            }
        };
        let written = !(prefix.is_empty() && suffix.is_empty());
        (written && !prefix.contains(EVALUATED) && !suffix.contains(EVALUATED)).then(|| Self {
            prefix: prefix.to_ascii_lowercase(),
            suffix: suffix.to_ascii_lowercase(),
            properties,
        })
    }

    fn matches(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        name.strip_prefix(&self.prefix)
            .is_some_and(|rest| rest.ends_with(&self.suffix))
    }
}

/// Whether the written path leads into a restored package, which may not be there yet.
fn into_a_package(path: &str) -> bool {
    let mut after = path.split('/').skip_while(|part| *part != "packages");
    after.next().is_some() && after.all(|part| part != "..")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use deps_core::net_policy::MapEnv;
    use deps_core::{EcosystemId, PackageName};

    use super::super::{Routing, RoutingScope};
    use super::*;

    fn read(file: &str) -> Findings {
        let properties = RefCell::default();
        let reader = Reader {
            project: Path::new("/w/src"),
            asks_project: &Cell::new(false),
            pass: Pass::Judge,
            properties: &properties,
            listings: &Listings::default(),
        };
        reader.project_file(Path::new("/w/src/app.csproj"), file)
    }

    fn pulls(path: &str) -> Vec<Pull> {
        read(&format!("<Project><Import Project=\"{path}\" /></Project>")).pulls
    }

    fn workspace(directories: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("temp dir");
        for directory in directories {
            std::fs::create_dir_all(root.path().join(directory)).expect("dir");
        }
        root
    }

    #[test]
    fn one_directory_however_written_is_listed_once() {
        let root = workspace(&["eng", "src/p1", "src/p2"]);
        let listings = Listings::default();
        for written in ["eng", "src/p1/../../eng", "src/p2/../../eng"] {
            let dir = NormalDir::new(&root.path().join(written)).expect("normal form");
            assert!(listings.below(&dir).is_ok(), "{written}");
        }
        assert_eq!(listings.0.borrow().len(), 1);
    }

    #[test]
    fn a_directory_has_a_normal_form_only_where_it_names_the_same_one() {
        let root = workspace(&["eng"]);
        let normal = |written: &str| NormalDir::new(&root.path().join(written));

        assert_eq!(NormalDir::new(Path::new("eng")), None);
        // One spelling resolves and the other does not.
        #[cfg(unix)]
        assert_eq!(normal("missing/../eng"), None);
        // Neither does, so the missing-directory rule decides.
        assert_eq!(normal("missing/../gone"), normal("gone"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_on_the_way_counts_only_when_it_leads_elsewhere() {
        let root = workspace(&["eng", "beside", "other/eng", "other/p1"]);
        let link = |from: &str, to: &str| {
            std::os::unix::fs::symlink(root.path().join(to), root.path().join(from))
                .expect("symlink");
        };
        link("elsewhere", "other/p1");
        link("sibling", "beside");
        let normal = |written: &str| NormalDir::new(&root.path().join(written));

        assert_eq!(normal("elsewhere/../eng"), None);
        assert_eq!(normal("sibling/../eng"), normal("eng"));
    }

    #[test]
    fn only_a_stock_import_needs_no_reading() {
        for path in [
            r"$(MSBuildExtensionsPath32)\Microsoft\x.targets",
            r"$(MSBuildExtensionsPath)\$(MSBuildToolsVersion)\Microsoft.Common.props",
            r"$(VSToolsPath)\Web\*.targets",
        ] {
            assert_eq!(pulls(path), [], "{path}");
        }
        for path in [
            r"$(SolutionDir).nuget\NuGet.targets",
            "$(X)",
            "eng/*.props",
            "$(MSBuildToolsPath)/../x.targets",
            "$(SolutionDir)packages/x.targets",
            "$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(D)../'))",
        ] {
            assert_eq!(pulls(path), [Pull::Unread], "{path}");
        }
        for path in [
            r"..\eng\feeds.props",
            r"$(MsBuildThisFileDirectory)..\eng\feeds.props",
            "$(MSBuildThisFileDirectory)/../eng/feeds.props",
        ] {
            let local = [Pull::Local(vec!["/w/src/../eng/feeds.props".into()])];
            assert_eq!(pulls(path), local, "{path}");
        }
        assert_eq!(
            pulls(r"..\packages\Lib.1.0\build\Lib.targets"),
            [Pull::Restored(
                "/w/src/../packages/Lib.1.0/build/Lib.targets".into()
            )]
        );
        assert_eq!(
            pulls(r"$(MSBuildThisFileDirectory)packages\Lib.1.0\build\Lib.targets"),
            [Pull::Restored(
                "/w/src/packages/Lib.1.0/build/Lib.targets".into()
            )]
        );
        let sdk = r#"<Project><Import Project="Sdk.props" Sdk="Microsoft.NET.Sdk"/></Project>"#;
        assert_eq!(read(sdk).pulls, []);
        assert_eq!(read("<Project>").own, Evidence::Unknown);
    }

    const PLAIN: &str =
        "<Project><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>";
    const FEEDS: &str =
        "<Project><PropertyGroup><RestoreSources>x</RestoreSources></PropertyGroup></Project>";
    const APP: &str = "src/app/app.csproj";

    /// Whether a name stays private for the manifest at `manifest` of a workspace of `files`,
    /// with `variables` set.
    fn private_in(manifest: &str, files: &[(&str, &str)], variables: &[(&str, &str)]) -> bool {
        let (root, system) = (workspace(&[]), workspace(&[]));
        for (file, content) in files {
            let path = root.path().join(file);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, content).expect("file");
        }
        let env = variables.iter().fold(MapEnv::new(), |env, (name, value)| {
            env.with_var(name, value)
        });
        let oracle = RoutingOracle::new(root.path().to_path_buf(), None, Arc::new(env))
            .with_system_root(system.path().to_path_buf());
        let path = root.path().join(manifest);
        let content = std::fs::read_to_string(&path).expect("manifest");
        let scope = RoutingScope::Manifest {
            path: &path,
            content: &content,
        };
        oracle.route(EcosystemId::NuGet, &PackageName::new("Acme.Core"), scope) == Routing::Private
    }

    fn private(files: &[(&str, &str)]) -> bool {
        private_in(APP, files, &[])
    }

    fn assigning(property: &str, value: &str) -> String {
        format!(
            "<Project><PropertyGroup><{property}>{value}</{property}></PropertyGroup></Project>"
        )
    }

    #[test]
    fn a_response_file_of_a_project_or_solution_directory_is_read() {
        let feeds = "-p:RestoreSources=https://f.corp.invalid/v3/index.json";
        for file in ["src/app/MSBuild.rsp", "MSBuild.rsp"] {
            assert!(private(&[(APP, PLAIN), (file, feeds)]), "{file}");
        }
        let quiet = [
            (APP, PLAIN),
            ("src/app/MSBuild.rsp", "-nologo -maxcpucount"),
        ];
        assert!(!private(&quiet));
    }

    #[test]
    fn solution_targets_are_imported_by_name() {
        assert!(private(&[
            (APP, PLAIN),
            ("Directory.Solution.targets", FEEDS)
        ]));
    }

    #[test]
    fn files_of_a_moved_extensions_directory_are_judged() {
        let cases = [
            (
                "BaseIntermediateOutputPath",
                "$(MSBuildThisFileDirectory)eng/obj/$(MSBuildProjectName)/",
                "eng/obj/app/app.csproj.feeds.props",
            ),
            (
                "MSBuildProjectExtensionsPath",
                r"..\ext\",
                "src/ext/app.csproj.feeds.targets",
            ),
            (
                "MSBuildProjectExtensionsPath",
                "$(MSBuildProjectDirectory)/ext",
                "src/app/ext/app.csproj.feeds.props",
            ),
            (
                "ArtifactsPath",
                "$(MSBuildThisFileDirectory)out",
                "out/obj/app/app.csproj.feeds.props",
            ),
            (
                "UseArtifactsOutput",
                "true",
                "artifacts/obj/app/app.csproj.feeds.props",
            ),
        ];
        for (property, value, file) in cases {
            let props = assigning(property, value);
            let files = [(APP, PLAIN), ("Directory.Build.props", &*props)];
            assert!(!private(&files), "{property} {value}: nothing checked in");
            assert!(
                private(&[files[0], files[1], (file, FEEDS)]),
                "{property} {value}"
            );
            assert!(
                !private(&[files[0], files[1], (file, PLAIN)]),
                "{property} {value}: a harmless file"
            );
        }
    }

    #[test]
    fn artifacts_without_shared_properties_are_in_the_project_directory() {
        let app = assigning("UseArtifactsOutput", "true");
        let feeds = ("src/app/artifacts/obj/app/app.csproj.feeds.props", FEEDS);
        assert!(!private(&[(APP, &app)]));
        assert!(private(&[(APP, &app), feeds]));
    }

    #[test]
    fn a_directory_taken_from_another_extensions_property_is_judged_where_that_is_set() {
        let props = assigning(
            "MSBuildProjectExtensionsPath",
            r"$(BaseIntermediateOutputPath)\",
        );
        assert!(!private(&[(APP, PLAIN), ("Directory.Build.props", &props)]));
    }

    #[test]
    fn an_extensions_directory_that_cannot_be_told_is_private() {
        for value in [
            "$(SolutionDir)obj/",
            "$(MSBuildThisFileDirectory)$(Kind)/",
            "$(MSBuildThisFileDirectory)$(MSBuildProjectName)/../eng/",
            "eng/*/obj",
        ] {
            let props = assigning("BaseIntermediateOutputPath", value);
            let files = [(APP, PLAIN), ("Directory.Build.props", &*props)];
            assert!(private(&files), "{value}");
        }
    }

    #[test]
    fn an_extensions_directory_set_outside_the_project_files_is_private() {
        for argument in [
            "-p:BaseIntermediateOutputPath=eng/",
            "-p:MSBuildProjectExtensionsPath=eng/",
            "-p:ArtifactsPath=eng",
            "-p:UseArtifactsOutput=true",
        ] {
            let files = [(APP, PLAIN), ("Directory.Build.rsp", argument)];
            assert!(private(&files), "{argument}");
        }
        for name in [
            "BaseIntermediateOutputPath",
            "MSBUILDPROJECTEXTENSIONSPATH",
            "ArtifactsPath",
        ] {
            assert!(private_in(APP, &[(APP, PLAIN)], &[(name, "/x")]), "{name}");
        }
        assert!(private_in(
            APP,
            &[(APP, PLAIN)],
            &[("UseArtifactsOutput", "true")]
        ));
        assert!(!private_in(
            APP,
            &[(APP, PLAIN)],
            &[("UseArtifactsOutput", "false")]
        ));
    }

    #[test]
    fn what_restore_generates_is_not_judged() {
        let generated =
            "<Project><Import Project=\"$(NuGetPackageRoot)a/1.0.0/build/a.props\"/></Project>";
        let restored = [
            (APP, PLAIN),
            ("src/app/obj/app.csproj.nuget.g.props", generated),
            ("src/app/obj/app.csproj.nuget.g.targets", generated),
        ];
        assert!(!private(&restored));
        let checked_in = [(APP, PLAIN), ("src/app/obj/app.csproj.feeds.props", FEEDS)];
        assert!(private(&checked_in));
    }
}
