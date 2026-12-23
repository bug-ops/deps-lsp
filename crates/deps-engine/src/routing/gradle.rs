//! Whether a Gradle script, Groovy or Kotlin, or a script it applies, names a repository other
//! than the public defaults. A script is a program, so only shapes known to be harmless leave a
//! name public: anything else done to `repositories`, and any script that cannot be tokenised,
//! does not.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use deps_core::config_trust::may_exist;
use deps_core::fs_probe::config_ancestors;

use super::follow::{self, Findings, MAX_FILES, Pull};
use super::{Evidence, RoutingOracle, check_file};

const PUBLIC_REPOSITORIES: [&str; 4] = ["mavenCentral", "google", "gradlePluginPortal", "jcenter"];

/// What the closure of a public repository may say without moving its address.
const CLOSURE_WORDS: [&str; 4] = ["content", "mavenContent", "metadataSources", "name"];

/// Deepest `${…}` read inside strings.
const MAX_INTERPOLATION_DEPTH: usize = 16;

/// What a path starts with to be read from the root project's directory. A path under it, or
/// under the project's directory, is written out, not computed.
const ROOT_DIRS: [&str; 8] = [
    "$rootDir/",
    "${rootDir}/",
    "$settingsDir/",
    "${settingsDir}/",
    "$rootProject.projectDir/",
    "${rootProject.projectDir}/",
    "${rootProject.rootDir}/",
    "${project.rootDir}/",
];

/// What a path starts with to be read from the project's directory.
const PROJECT_DIRS: [&str; 3] = ["$projectDir/", "${projectDir}/", "${project.projectDir}/"];

/// The names [`ROOT_DIRS`] and [`PROJECT_DIRS`] start with, which a script can give another
/// value.
const DIRECTORY_NAMES: [&str; 3] = ["rootDir", "settingsDir", "projectDir"];

/// What `apply` adds plugins, not scripts, when called on.
const PLUGIN_CONTAINERS: [&str; 2] = ["plugins", "pluginManager"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    /// A string, without its quotes.
    Text(&'a str),
    Punct(char),
}

/// The script an `apply` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied<'a> {
    /// A written-out path under the root project's directory.
    FromRoot(&'a str),
    /// A written-out path under the project's directory.
    FromProject(&'a str),
    /// A written-out relative path.
    Relative(&'a str),
    /// Computed or remote, so not read.
    Unread,
}

/// What one script says.
struct Script<'a> {
    declares: Evidence,
    applies: Vec<Applied<'a>>,
    tokens: Vec<Token<'a>>,
}

/// Most parts of an included project's path that are followed.
const MAX_SEGMENTS: usize = 32;

/// The words whose handling scans the brackets around them, so that a script holding very many
/// is not judged.
const SCANNING_WORDS: [&str; 4] = ["apply", "repositories", "getRepositories", "publishing"];

/// The words for blocks that run for other projects, where a project path is theirs.
const OTHER_PROJECTS: [&str; 2] = ["subprojects", "allprojects"];

/// The calls of a `tasks` chain that still answer with tasks.
const TASK_CALLS: [&str; 17] = [
    "tasks",
    "named",
    "getByName",
    "getByPath",
    "findByName",
    "findByPath",
    "register",
    "create",
    "maybeCreate",
    "withType",
    "matching",
    "all",
    "configureEach",
    "configure",
    "get",
    "first",
    "single",
];

/// The words that lead from a task to a project, which a script can be applied to.
const PROJECT_WORDS: [&str; 3] = ["project", "getProject", "rootProject"];

/// The directories a written-out `projectDir` gives one project.
#[derive(Debug, Default)]
struct Moved {
    dirs: BTreeSet<PathBuf>,
    /// An assignment outside any block or condition, so the project is nowhere else.
    certain: bool,
}

/// The subprojects a settings script, and the scripts it applies, include.
#[derive(Debug, Default)]
struct Subprojects {
    /// The literal `include` paths and their parents, without the leading colon.
    included: BTreeSet<String>,
    moved: HashMap<String, Moved>,
    /// An include, a project directory or a build file name is computed.
    unknown: bool,
}

/// The local Maven repository counts: what it holds cannot be told apart from what is published.
fn read(script: &str) -> Script<'_> {
    let unread = || Script {
        declares: Evidence::Unknown,
        applies: Vec::new(),
        tokens: Vec::new(),
    };
    let mut tokens = Vec::new();
    if (Lexer { rest: script }).code(0, &mut tokens).is_none() {
        return unread();
    }
    let scans = tokens.iter().filter(|token| {
        matches!(token, Token::Word(word)
            if SCANNING_WORDS.contains(word) || PUBLIC_REPOSITORIES.contains(word))
    });
    if scans.count() > MAX_FILES {
        return unread();
    }
    let tokens = without_publishing(&tokens);
    let shadowed = shadows_directory(&tokens);
    let own_tasks = rebinds_tasks(&tokens);
    let mut applies = Vec::new();
    for at in 0..tokens.len() {
        let (before, from) = tokens.split_at(at);
        if let [Token::Word("apply"), arguments @ ..] = from {
            applies.extend(applied(before, arguments, own_tasks));
        }
        if applies.len() > MAX_FILES {
            return unread();
        }
    }
    if shadowed {
        for applied in &mut applies {
            if matches!(applied, Applied::FromRoot(_) | Applied::FromProject(_)) {
                *applied = Applied::Unread;
            }
        }
    }
    Script {
        declares: Evidence::rerouted_if(
            (0..tokens.len()).any(|at| declaration(tokens.split_at(at).1)),
        ),
        applies,
        tokens,
    }
}

/// The evidence of the build or settings script at `path` and of the scripts it applies, for the
/// project in `project`.
pub(super) fn script(
    oracle: &RoutingOracle,
    project: &Path,
    path: &Path,
    content: &str,
) -> Evidence {
    judge(oracle, project, path, content, |_| {})
}

/// The build scripts of the projects that the settings scripts above `project` include, for a
/// caller that names no build script itself.
pub(super) fn included_projects(oracle: &RoutingOracle, project: &Path) -> Evidence {
    Evidence::first(config_ancestors(project).flat_map(|top| {
        ["settings.gradle", "settings.gradle.kts"]
            .map(|name| check_settings(oracle, top, &top.join(name)))
    }))
}

fn check_settings(oracle: &RoutingOracle, top: &Path, path: &Path) -> Evidence {
    check_file(path, |content| {
        let subprojects = RefCell::new(Subprojects::default());
        let settings = judge(oracle, top, path, content, |tokens| {
            subprojects.borrow_mut().collect(top, tokens);
        });
        if settings != Evidence::Default {
            return settings;
        }
        subprojects.into_inner().judge(oracle, top)
    })
}

/// [`script`], handing the tokens of every script read to `inspect`.
fn judge(
    oracle: &RoutingOracle,
    project: &Path,
    path: &Path,
    content: &str,
    inspect: impl Fn(&[Token<'_>]),
) -> Evidence {
    let top = path.parent().unwrap_or(project);
    let roots = root_dirs(top);
    let per_project = Cell::new(false);
    follow::text(oracle, path, content, |from, content| {
        let mut script = read(content);
        inspect(&script.tokens);
        let other_projects = script
            .tokens
            .iter()
            .any(|token| matches!(token, Token::Word(word) if OTHER_PROJECTS.contains(word)));
        per_project.set(per_project.get() || other_projects);
        // In such a block, and in what it applies, a project path is another project's.
        if per_project.get() {
            for applied in &mut script.applies {
                if matches!(applied, Applied::FromProject(_) | Applied::Relative(_)) {
                    *applied = Applied::Unread;
                }
            }
        }
        // Gradle reads a relative path from the project, which for a script applied by another
        // is the one that started the chain or the one judged.
        let relative: Vec<&Path> = [from.parent(), Some(top), Some(project)]
            .into_iter()
            .flatten()
            .collect();
        Findings {
            own: script.declares,
            pulls: script
                .applies
                .into_iter()
                .map(|applied| pull(applied, &roots, &relative))
                .collect(),
        }
    })
}

impl Subprojects {
    /// Records what the settings script holding `tokens`, in `top`, says about subprojects.
    fn collect(&mut self, top: &Path, tokens: &[Token<'_>]) {
        use Token::{Punct, Word};
        let mut depth = 0_usize;
        for at in 0..tokens.len() {
            let (before, from) = tokens.split_at(at);
            match from {
                [Punct('{'), ..] => depth += 1,
                [Punct('}'), ..] => depth = depth.saturating_sub(1),
                [Word("include"), arguments @ ..]
                    if !matches!(before, [.., Word("fun" | "void" | "def")]) =>
                {
                    self.include(arguments);
                }
                [
                    Word("includeFlat" | "setProjectDir" | "setBuildFileName"),
                    ..,
                ]
                | [Word("buildFileName"), Punct('='), ..] => self.unknown = true,
                [Word("projectDir"), Punct('='), value @ ..]
                    if value.first() != Some(&Punct('=')) =>
                {
                    self.relocate(top, depth, before, value);
                }
                _ => {}
            }
        }
    }

    /// The literal arguments of one `include`; anything else is computed.
    fn include(&mut self, arguments: &[Token<'_>]) {
        use Token::{Punct, Text};
        let (mut rest, parenthesized) = match arguments {
            [Punct('('), rest @ ..] => (rest, true),
            rest => (rest, false),
        };
        while let [Text(path), tail @ ..] = rest {
            let segments: Vec<&str> = path.split(':').filter(|part| !part.is_empty()).collect();
            if segments.len() > MAX_SEGMENTS
                || segments
                    .iter()
                    .any(|part| part.contains(['$', '/', '\\']) || matches!(*part, "." | ".."))
            {
                break;
            }
            self.included.extend(
                (1..=segments.len())
                    .filter_map(|len| segments.get(..len).map(|parents| parents.join(":"))),
            );
            rest = match tail {
                [Punct(','), Punct(')'), ..] if parenthesized => return,
                [Punct(','), next @ ..] => next,
                [Punct(')'), after @ ..] if parenthesized && ends_value(after) => return,
                after if !parenthesized && ends_value(after) => return,
                _ => break,
            };
        }
        self.unknown = true;
    }

    /// An assignment to `projectDir`, of which only `project(':a').projectDir = file('…')` is
    /// understood.
    fn relocate(&mut self, top: &Path, depth: usize, before: &[Token<'_>], value: &[Token<'_>]) {
        let conditional = depth > 0
            || matches!(
                before,
                [
                    ..,
                    Token::Punct(')') | Token::Word("else"),
                    Token::Word("project"),
                    Token::Punct('('),
                    Token::Text(_),
                    Token::Punct(')'),
                    Token::Punct('.'),
                ]
            );
        let project = relocated_project(before);
        let written = match target(value).0 {
            Applied::Relative(path) | Applied::FromProject(path) | Applied::FromRoot(path) => {
                Some(top.join(path))
            }
            Applied::Unread => None,
        };
        match (project, written) {
            (Some(project), Some(dir)) => {
                let moved = self.moved.entry(project).or_default();
                moved.dirs.insert(dir);
                moved.certain |= !conditional;
                if moved.dirs.len() > MAX_FILES {
                    self.unknown = true;
                }
            }
            _ => self.unknown = true,
        }
    }

    /// The build scripts of every included project, in the settings directory `top`.
    fn judge(self, oracle: &RoutingOracle, top: &Path) -> Evidence {
        if self.unknown || self.included.len() > MAX_FILES || self.moved.len() > MAX_FILES {
            return Evidence::Unknown;
        }
        let mut dirs = BTreeSet::new();
        for project in &self.included {
            self.directories(top, project, &mut dirs);
            if dirs.len() > MAX_FILES {
                return Evidence::Unknown;
            }
        }
        Evidence::first(dirs.iter().map(|dir| build_scripts(oracle, top, dir)))
    }

    /// Every directory `project` can be in. Gradle places a child below where its parent is
    /// when it is included, which may be before or after the parent moves, so both count.
    fn directories(&self, top: &Path, project: &str, dirs: &mut BTreeSet<PathBuf>) {
        if let Some(moved) = self.moved.get(project) {
            dirs.extend(moved.dirs.iter().cloned());
            if moved.certain {
                return;
            }
        }
        let parts: Vec<&str> = project.split(':').collect();
        let below = |base: &Path, rest: &[&str]| {
            rest.iter()
                .fold(base.to_path_buf(), |dir, part| dir.join(part))
        };
        dirs.insert(below(top, &parts));
        for len in 1..parts.len() {
            let (parent, rest) = parts.split_at(len);
            if let Some(moved) = self.moved.get(&parent.join(":")) {
                dirs.extend(moved.dirs.iter().map(|dir| below(dir, rest)));
            }
        }
    }
}

/// The evidence of the build scripts of the project in `dir`, which must stay in the workspace
/// or below the settings directory `top`.
fn build_scripts(oracle: &RoutingOracle, top: &Path, dir: &Path) -> Evidence {
    let target = match std::fs::canonicalize(dir) {
        Ok(target) => target,
        // Gradle would not find a script there either.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Evidence::Default,
        Err(_) => return Evidence::Unknown,
    };
    let inside = [&oracle.root, top]
        .into_iter()
        .any(|allowed| std::fs::canonicalize(allowed).is_ok_and(|root| target.starts_with(root)));
    if !inside {
        return Evidence::Unknown;
    }
    Evidence::first(["build.gradle", "build.gradle.kts"].map(|name| {
        let path = dir.join(name);
        check_file(&path, |content| script(oracle, dir, &path, content))
    }))
}

/// The project whose directory `before`, ending `project(':a').`, assigns, without the leading
/// colon. The root project is not one.
fn relocated_project(before: &[Token<'_>]) -> Option<String> {
    use Token::{Punct, Text, Word};
    let [
        ..,
        Word("project"),
        Punct('('),
        Text(path),
        Punct(')'),
        Punct('.'),
    ] = before
    else {
        return None;
    };
    let path = path.trim_matches(':');
    (!path.is_empty() && !path.contains('$')).then(|| path.to_string())
}

/// The evidence of a script of the operator's, outside any project: what it applies is not read.
pub(super) fn operator_script(content: &str) -> Evidence {
    let script = read(content);
    let applied = if script.applies.is_empty() {
        Evidence::Default
    } else {
        Evidence::Unknown
    };
    Evidence::first([script.declares, applied])
}

/// Whether the script gives a directory name its own value.
fn shadows_directory(tokens: &[Token<'_>]) -> bool {
    use Token::{Punct, Word};
    let names = |name: &&str| DIRECTORY_NAMES.contains(name);
    (0..tokens.len()).any(|at| {
        let (before, from) = tokens.split_at(at);
        match from {
            [
                Word("def" | "val" | "var" | "String" | "File"),
                Word(name),
                ..,
            ]
            | [Word(name), Punct('-'), Punct('>'), ..] => names(name),
            [Word(name), Punct('='), next, ..] => {
                names(name)
                    && *next != Punct('=')
                    // Moving a subproject leaves the script's own directories alone.
                    && !(*name == "projectDir" && relocated_project(before).is_some())
            }
            _ => false,
        }
    })
}

/// Every directory `rootDir` can be for the script in `script`: each one from there upwards
/// that has a settings file, as which build is started decides, else the script's own.
fn root_dirs(script: &Path) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = config_ancestors(script)
        .filter(|dir| {
            ["settings.gradle", "settings.gradle.kts"]
                .iter()
                .any(|name| may_exist(&dir.join(name)))
        })
        .map(Path::to_path_buf)
        .collect();
    if roots.is_empty() {
        roots.push(script.to_path_buf());
    }
    roots
}

fn pull(applied: Applied<'_>, roots: &[PathBuf], relative: &[&Path]) -> Pull {
    match applied {
        Applied::FromRoot(path) => Pull::Local(roots.iter().map(|root| root.join(path)).collect()),
        Applied::FromProject(path) | Applied::Relative(path) => {
            let mut candidates: Vec<PathBuf> = relative.iter().map(|dir| dir.join(path)).collect();
            candidates.dedup();
            Pull::Local(candidates)
        }
        Applied::Unread => Pull::Unread,
    }
}

/// The scripts named by the `apply` that `arguments` follow and `before` precedes. A call whose
/// shape is not understood names a script that is not read.
fn applied<'a>(before: &[Token<'a>], arguments: &[Token<'a>], own_tasks: bool) -> Vec<Applied<'a>> {
    use Token::{Punct, Word};
    match before {
        // Adds a plugin, or declares a method of that name.
        [.., Word(receiver), Punct('.')] if PLUGIN_CONTAINERS.contains(receiver) => {
            return Vec::new();
        }
        [.., Word("fun" | "void" | "def")] => return Vec::new(),
        // A copy specification of a task, not a script.
        [chain @ .., Punct('.')]
            if !own_tasks && matches!(arguments, [Punct('{'), ..]) && starts_with_tasks(chain) =>
        {
            return Vec::new();
        }
        _ => {}
    }
    match arguments {
        // `id("x") apply false` and `apply<MyPlugin>()`.
        [Word("true" | "false") | Punct('<'), ..]
        | [Punct('('), Word("true" | "false"), Punct(')'), ..] => Vec::new(),
        [Punct('{'), body @ ..] => applied_in_closure(body),
        _ => applied_by_name(arguments).unwrap_or_else(|| vec![Applied::Unread]),
    }
}

/// Whether the script may give `tasks` another meaning, such as a variable or a parameter:
/// every use of the container itself reads a member, indexes it or calls it.
fn rebinds_tasks(tokens: &[Token<'_>]) -> bool {
    use Token::{Punct, Word};
    tokens.iter().enumerate().any(|(at, token)| {
        *token == Word("tasks")
            && !matches!(
                tokens.get(at + 1),
                Some(Punct('.' | '{' | '[' | '(' | '?' | '<'))
            )
    })
}

/// Whether the member chain ending `tokens`, such as `tasks.named("jar").get()`, starts at
/// `tasks` and still answers with tasks: it names no project, and calls nothing that could
/// answer with something else.
fn starts_with_tasks(mut tokens: &[Token<'_>]) -> bool {
    use Token::{Punct, Word};
    let mut called = false;
    loop {
        match tokens {
            // Arguments, type arguments and closures of a link in the chain.
            [head @ .., Punct(close @ (')' | '>' | ']' | '}'))] => {
                let open = match close {
                    ')' => '(',
                    '>' => '<',
                    ']' => '[',
                    _ => '{',
                };
                let Some(start) = opening(head, open, *close) else {
                    return false;
                };
                let (before, group) = head.split_at(start);
                if group
                    .iter()
                    .any(|token| matches!(token, Word(word) if PROJECT_WORDS.contains(word)))
                {
                    return false;
                }
                called = true;
                tokens = before;
            }
            // `?.` and `!!.`.
            [head @ .., Punct('?' | '!')] => tokens = head,
            [head @ .., Word(name)] => {
                let answers_tasks = if called {
                    TASK_CALLS.contains(name)
                } else {
                    !PROJECT_WORDS.contains(name)
                };
                match head {
                    [head @ .., Punct('.')] if answers_tasks => {
                        called = false;
                        tokens = head;
                    }
                    _ => return answers_tasks && *name == "tasks",
                }
            }
            _ => return false,
        }
    }
}

/// Where the group closed just after `tokens` was opened.
fn opening(tokens: &[Token<'_>], open: char, close: char) -> Option<usize> {
    let mut depth = 0_usize;
    for (at, token) in tokens.iter().enumerate().rev() {
        if *token == Token::Punct(close) {
            depth += 1;
        } else if *token == Token::Punct(open) {
            if depth == 0 {
                return Some(at);
            }
            depth -= 1;
        }
    }
    None
}

/// The `from` calls of the `apply { … }` closure `tokens` starts inside of.
fn applied_in_closure<'a>(tokens: &[Token<'a>]) -> Vec<Applied<'a>> {
    use Token::{Punct, Word};
    let Some((body, _)) = split_group(tokens, '{', '}') else {
        return vec![Applied::Unread];
    };
    (0..body.len())
        .filter_map(|at| match body.split_at(at).1 {
            [Word("from"), Punct('(' | '='), value @ ..] | [Word("from"), value @ ..] => {
                Some(target(value).0)
            }
            _ => None,
        })
        .collect()
}

/// The `from` entries of `apply from: …`, `apply(from = …)` and `apply(mapOf("from" to …))`,
/// `None` when the arguments are not a map written out.
fn applied_by_name<'a>(mut rest: &[Token<'a>]) -> Option<Vec<Applied<'a>>> {
    use Token::{Punct, Text, Word};
    while let [Punct('(' | '['), tail @ ..] = rest {
        rest = tail;
    }
    if let [Word("mapOf"), Punct('('), tail @ ..] = rest {
        rest = tail;
    }
    let mut applies = Vec::new();
    loop {
        let [
            Word(key) | Text(key),
            Punct(':' | '=') | Word("to"),
            value @ ..,
        ] = rest
        else {
            return None;
        };
        let after = match *key {
            "from" => {
                let (applied, after) = target(value);
                applies.push(applied);
                after
            }
            "plugin" | "to" | "type" => after_value(value),
            _ => return None,
        };
        match after {
            [Punct(','), Punct(')' | ']'), ..] => return Some(applies),
            [Punct(','), next @ ..] => rest = next,
            after if ends_value(after) => return Some(applies),
            _ => return None,
        }
    }
}

/// Whether nothing at the start of `tokens` continues the value before them.
fn ends_value(tokens: &[Token<'_>]) -> bool {
    matches!(
        tokens.first(),
        None | Some(Token::Word(_) | Token::Punct(',' | ')' | ']' | ';' | '}' | '@'))
    )
}

/// The script the expression at the start of `tokens` names, and what follows it.
fn target<'t, 'a>(tokens: &'t [Token<'a>]) -> (Applied<'a>, &'t [Token<'a>]) {
    use Token::{Punct, Text, Word};
    let (applied, rest) = match tokens {
        [Text(path), rest @ ..]
        | [Word("file"), Text(path), rest @ ..]
        | [Word("file"), Punct('('), Text(path), Punct(')'), rest @ ..]
        | [
            Word("project"),
            Punct('.'),
            Word("file"),
            Punct('('),
            Text(path),
            Punct(')'),
            rest @ ..,
        ] => (written(path), rest),
        [
            Word("rootProject"),
            Punct('.'),
            Word("file"),
            Punct('('),
            Text(path),
            Punct(')'),
            rest @ ..,
        ] => match written(path) {
            Applied::Relative(path) | Applied::FromProject(path) => (Applied::FromRoot(path), rest),
            other => (other, rest),
        },
        _ => return (Applied::Unread, tokens),
    };
    // Concatenation, a call on the result or an alternative names another path.
    if ends_value(rest) {
        (applied, rest)
    } else {
        (Applied::Unread, rest)
    }
}

/// The path a string means, when nothing but a known directory is interpolated into it.
fn written(path: &str) -> Applied<'_> {
    let under = |dirs: &[&str]| dirs.iter().find_map(|dir| path.strip_prefix(dir));
    let (applied, path): (fn(_) -> _, _) = match (under(&ROOT_DIRS), under(&PROJECT_DIRS)) {
        (Some(rest), _) => (Applied::FromRoot, rest),
        (None, Some(rest)) => (Applied::FromProject, rest),
        (None, None) => (Applied::Relative, path),
    };
    if path.contains(['$', '\\']) || path.contains("://") {
        Applied::Unread
    } else {
        applied(path)
    }
}

/// What follows one value: a word or string with its member accesses and argument lists.
fn after_value<'t, 'a>(tokens: &'t [Token<'a>]) -> &'t [Token<'a>] {
    use Token::{Punct, Text, Word};
    let mut rest = match tokens {
        [Word(_) | Text(_), rest @ ..] => rest,
        rest => rest,
    };
    loop {
        rest = match rest {
            [Punct('.'), Word(_), tail @ ..] | [Punct(':'), Punct(':'), Word(_), tail @ ..] => tail,
            [Punct('('), body @ ..] => match split_group(body, '(', ')') {
                Some((_, after)) => after,
                None => return rest,
            },
            _ => return rest,
        };
    }
}

/// Whether `tokens` starts a declaration that can send names elsewhere.
fn declaration(tokens: &[Token<'_>]) -> bool {
    use Token::{Punct, Word};
    match tokens {
        // A publication, not a repository.
        [
            Word("maven"),
            Punct('('),
            Word("MavenPublication"),
            Punct(')'),
            ..,
        ] => false,
        [Word("maven" | "ivy" | "mavenLocal"), Punct('{' | '('), ..] | [Word("flatDir"), ..] => {
            true
        }
        [
            Word("repositories" | "getRepositories"),
            Punct('{'),
            body @ ..,
        ] => split_group(body, '{', '}').is_none_or(|(body, _)| !only_public(body)),
        // Any other use of the container, such as through a variable, is not understood.
        [Word("repositories" | "getRepositories"), ..] => true,
        [Word(name), Punct('(' | '{'), ..] if PUBLIC_REPOSITORIES.contains(name) => {
            public_repository(tokens).is_none_or(|rest| rest.first() == Some(&Punct('.')))
        }
        _ => false,
    }
}

/// What follows a public repository that keeps its address, `None` when `tokens` is not one.
fn public_repository<'t, 'a>(tokens: &'t [Token<'a>]) -> Option<&'t [Token<'a>]> {
    use Token::{Punct, Word};
    let [Word(name), rest @ ..] = tokens else {
        return None;
    };
    if !PUBLIC_REPOSITORIES.contains(name) {
        return None;
    }
    let rest = match rest {
        [Punct('('), Punct(')'), rest @ ..] => rest,
        [Punct('('), ..] => return None,
        rest => rest,
    };
    match rest {
        [Punct('{'), body @ ..] => {
            let (body, after) = split_group(body, '{', '}')?;
            keeps_address(body).then_some(after)
        }
        rest => Some(rest),
    }
}

fn keeps_address(closure: &[Token<'_>]) -> bool {
    let mut depth = 0_usize;
    closure.iter().all(|token| match token {
        Token::Punct('{') => {
            depth += 1;
            true
        }
        Token::Punct('}') => {
            depth = depth.saturating_sub(1);
            true
        }
        _ if depth > 0 => true,
        Token::Word(word) => CLOSURE_WORDS.contains(word),
        Token::Text(_) => true,
        Token::Punct(punct) => matches!(punct, '=' | ';'),
    })
}

fn only_public(mut block: &[Token<'_>]) -> bool {
    loop {
        block = match block {
            [] => return true,
            [Token::Punct(';'), rest @ ..] => rest,
            _ => match public_repository(block) {
                Some(rest) => rest,
                None => return false,
            },
        };
    }
}

/// The body of the group `tokens` starts inside of, and what follows its `close`.
fn split_group<'t, 'a>(
    tokens: &'t [Token<'a>],
    open: char,
    close: char,
) -> Option<(&'t [Token<'a>], &'t [Token<'a>])> {
    let mut depth = 0_usize;
    for (at, token) in tokens.iter().enumerate() {
        if *token == Token::Punct(open) {
            depth += 1;
        } else if *token == Token::Punct(close) {
            if depth == 0 {
                let (body, after) = tokens.split_at(at);
                return Some((body, after.split_first()?.1));
            }
            depth -= 1;
        }
    }
    None
}

/// `tokens` without its `publishing` blocks, which say where the project is published to, not
/// where its dependencies come from.
fn without_publishing<'a>(mut rest: &[Token<'a>]) -> Vec<Token<'a>> {
    use Token::{Punct, Word};
    let mut kept = Vec::with_capacity(rest.len());
    while let Some((token, tail)) = rest.split_first() {
        if *token == Word("publishing") {
            let body = match tail {
                [Punct('{'), body @ ..]
                | [
                    Punct('.'),
                    Word("repositories" | "publications"),
                    Punct('{'),
                    body @ ..,
                ] => Some(body),
                _ => None,
            };
            if let Some((_, after)) = body.and_then(|body| split_group(body, '{', '}')) {
                rest = after;
                continue;
            }
        }
        kept.push(*token);
        rest = tail;
    }
    kept
}

/// Just enough of Groovy and Kotlin to tell code from strings and comments. Every method
/// answers `None` for what the two languages could read differently.
struct Lexer<'a> {
    rest: &'a str,
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

impl<'a> Lexer<'a> {
    fn bump(&mut self) -> Option<char> {
        let mut chars = self.rest.chars();
        let c = chars.next()?;
        self.rest = chars.as_str();
        Some(c)
    }

    fn eat(&mut self, prefix: &str) -> bool {
        let rest = self.rest.strip_prefix(prefix);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    /// Reads code to the end, or, at a `depth` above zero, to the `}` closing an interpolation.
    fn code(&mut self, depth: usize, tokens: &mut Vec<Token<'a>>) -> Option<()> {
        let mut braces = 0_usize;
        loop {
            let from = self.rest;
            let Some(c) = self.bump() else {
                return (depth == 0 && braces == 0).then_some(());
            };
            let token = match c {
                c if c.is_whitespace() => continue,
                '/' if self.eat("/") => {
                    self.rest = self.rest.split_once('\n').map_or("", |(_, rest)| rest);
                    continue;
                }
                '/' if self.eat("*") => {
                    self.block_comment()?;
                    continue;
                }
                // Groovy's `/…/` where an operand starts; neither language divides there.
                '/' if matches!(
                    tokens.last(),
                    Some(Token::Punct(
                        '=' | '~' | '(' | ',' | '[' | '{' | ':' | ';' | '!' | '&' | '|' | '?'
                    ))
                ) =>
                {
                    Token::Text(self.slashy(depth)?)
                }
                '/' => {
                    self.division()?;
                    Token::Punct('/')
                }
                '$' if self.rest.starts_with('/') => return None,
                '"' | '\'' => Token::Text(self.string(c, depth)?),
                '`' => {
                    let (word, rest) = self.rest.split_once('`')?;
                    self.rest = rest;
                    Token::Word(word)
                }
                '\\' => return None,
                c if is_word(c) => {
                    let end = from.find(|c| !is_word(c)).unwrap_or(from.len());
                    let (word, rest) = from.split_at(end);
                    self.rest = rest;
                    Token::Word(word)
                }
                '{' => {
                    braces += 1;
                    Token::Punct('{')
                }
                '}' if braces == 0 => return (depth > 0).then_some(()),
                '}' => {
                    braces -= 1;
                    Token::Punct('}')
                }
                other => Token::Punct(other),
            };
            tokens.push(token);
        }
    }

    fn block_comment(&mut self) -> Option<()> {
        let (body, rest) = self.rest.split_once("*/")?;
        self.rest = rest;
        // Kotlin nests block comments and Groovy does not.
        (!body.contains("/*")).then_some(())
    }

    /// Reads the `${…}` of a string.
    fn interpolation(&mut self, depth: usize) -> Option<()> {
        if depth >= MAX_INTERPOLATION_DEPTH {
            return None;
        }
        self.code(depth + 1, &mut Vec::new())
    }

    /// The content of a `/…/` string, read after its opening slash.
    fn slashy(&mut self, depth: usize) -> Option<&'a str> {
        let content = self.rest;
        loop {
            match self.bump()? {
                '/' => return content.get(..content.len() - self.rest.len() - 1),
                '\\' => {
                    self.eat("/");
                }
                '\n' => return None,
                '$' if self.eat("{") => self.interpolation(depth)?,
                _ => {}
            }
        }
    }

    /// Groovy also writes strings as `/…/`, whose braces and quotes would be read as code.
    fn division(&self) -> Option<()> {
        let line = self.rest.lines().next().unwrap_or_default();
        line.split_once('/')
            .is_none_or(|(span, _)| !span.contains(['{', '}', '"', '\'', '\\']))
            .then_some(())
    }

    /// The content of the string `quote` opens.
    fn string(&mut self, quote: char, depth: usize) -> Option<&'a str> {
        let closing = if quote == '"' { "\"\"" } else { "''" };
        let multiline = self.eat(closing);
        let content = self.rest;
        loop {
            match self.bump()? {
                // Groovy reads escapes in a multi-line string and Kotlin does not.
                '\\' => {
                    if self.bump()? == quote && multiline {
                        return None;
                    }
                }
                '\n' if !multiline => return None,
                '$' if quote == '"' && self.eat("{") => self.interpolation(depth)?,
                c if c == quote && (!multiline || self.eat(closing)) => {
                    // Kotlin takes the last three quotes of a run as the end.
                    while multiline && quote == '"' && self.eat("\"") {}
                    let delimiter = if multiline { 3 } else { 1 };
                    return content.get(..content.len() - self.rest.len() - delimiter);
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishing_blocks_name_no_dependency_repository() {
        for source in [
            "publishing { publications { maven(MavenPublication) { from(components[\"java\"]) } } }",
            "publishing {\n  repositories {\n    maven { url = \"${repo}\" }\n  }\n}",
            "publishing.repositories { maven { url = uri(\"x\") } }",
            "publications.maven(MavenPublication)",
            "tasks.publishToMavenLocal { }",
        ] {
            assert_eq!(read(source).declares, Evidence::Default, "{source}");
        }
        for source in [
            "publishing { repositories { maven {} } }\nrepositories { maven { url = uri(\"x\") } }",
            "repositories { mavenLocal() }",
        ] {
            assert_eq!(read(source).declares, Evidence::Rerouted, "{source}");
        }
        let unclosed = "publishing { \nrepositories { maven { url = uri(\"x\") } }";
        assert_eq!(read(unclosed).declares, Evidence::Unknown);
    }

    #[test]
    fn only_known_uses_of_repositories_stay_public() {
        for source in [
            "plugins { id(\"maven-publish\") }\nrepositories { mavenCentral(); google() }",
            "repositories {\n google {\n  content {\n   includeGroupByRegex(\"com\\\\.a.*\")\n  }\n }\n}",
            "repositories { mavenCentral { name = 'Central' } }",
            "dependencies { implementation(libs.google.material); x = a / b // }\n }",
            "apply plugin: 'java'\nid(\"x\") apply false",
            "def x = \"${a[\"}\"]}\" + '${' + \"\"\"}\"\"\" /* { */",
            "field(value = \"\"\"\"$value\"\"\"\", comment = null)",
            "it.version ==~ /(?i).*[.-]${qualifier}[.\\d-]*/",
            "x = ~/a{/",
        ] {
            assert_eq!(read(source).declares, Evidence::Default, "{source}");
        }
        for source in [
            "repositories { if (x) { mavenCentral() } }",
            "repositories { mavenCentral { url = uri(\"x\") } }",
            "repositories { mavenCentral().url = uri(\"x\") }",
            "repositories { mavenCentral(mapOf(\"url\" to \"x\")) }",
            "repositories.add(corp)",
            "repositories.google().url = x",
            "def r = repositories.mavenCentral(); r.url = x",
            "google { artifactUrls('x') }",
            "ivy(url)",
        ] {
            assert_eq!(read(source).declares, Evidence::Rerouted, "{source}");
        }
        for source in ["x = '{", "/* /* */", "x = $/ { /$", "a \\u007b"] {
            assert_eq!(read(source).declares, Evidence::Unknown, "{source}");
        }
    }

    #[test]
    fn every_form_of_apply_names_its_script() {
        use Applied::{FromRoot, Relative, Unread};
        for (source, applies) in [
            (
                "apply from: \"$rootDir/a.gradle\"",
                vec![FromRoot("a.gradle")],
            ),
            (
                "apply(from = rootProject.file(\"a.gradle\"))",
                vec![FromRoot("a.gradle")],
            ),
            (
                "apply(mapOf(\"to\" to project(\":x\"), \"from\" to \"a\"))",
                vec![Relative("a")],
            ),
            ("apply plugin: 'java'\nfrom = 'x'", vec![]),
            ("apply<MyPlugin>()\nx.copy { from(dir) }", vec![]),
            ("apply { from(uri(\"x\")) }", vec![Unread]),
            ("apply from: \"$corp/a.gradle\"", vec![Unread]),
        ] {
            assert_eq!(read(source).applies, applies, "{source}");
        }
    }
}
