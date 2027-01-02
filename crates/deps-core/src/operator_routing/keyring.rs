//! The `keyring` program pip, uv and PDM keep index logins in: which one runs, what it sees, and
//! when it is run again (#2666).
//!
//! No code of a checked project may run through it: the program, every `PATH` entry and every
//! path it is given lie outside the workspace.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::access::Workspace;
use super::login::IndexLogin;
use crate::net_policy::EnvSource;
use crate::secret::Redacted;

/// How long one run may take, a password prompt included.
const RUN_TIMEOUT: Duration = Duration::from_mins(2);

/// Most bytes read from either stream.
const MAX_OUTPUT_BYTES: u64 = 64 * 1024;

/// The wait after the first unproductive run, doubled after each further one.
const FIRST_RETRY: Duration = Duration::from_mins(5);

/// The longest wait between two questions about a name that has no entry.
const MAX_ABSENT_RETRY: Duration = Duration::from_hours(1);

/// How long after a refused page another one does not run the program again.
const PAGE_RECHECK: Duration = Duration::from_mins(5);

/// Runs in a row without an accepted login after which none follows.
const MAX_UNPRODUCTIVE_RUNS: u32 = 5;

/// Variables the program sees as they are.
const PLAIN_VARIABLES: [&str; 18] = [
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "USERPROFILE",
    "SystemRoot",
    "PATHEXT",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
];

/// The one further plain variable: which backend the operator chose.
const BACKEND_VARIABLE: &str = "PYTHON_KEYRING_BACKEND";

/// Variables naming files or directories, passed only when they lie outside the workspace.
const PATH_VARIABLES: [&str; 14] = [
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "APPDATA",
    "LOCALAPPDATA",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
];

/// The parts of the operator's environment the program may see.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct KeyringEnvironment {
    path: Option<OsString>,
    plain: Vec<(String, OsString)>,
    paths: Vec<(&'static str, OsString)>,
}

/// A value may be a proxy URL with credentials, so none is shown.
impl std::fmt::Debug for KeyringEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringEnvironment").finish_non_exhaustive()
    }
}

impl KeyringEnvironment {
    pub(crate) fn capture(env: &(impl EnvSource + ?Sized)) -> Self {
        let locale = env.var_names_with_prefix("LC_");
        let plain = PLAIN_VARIABLES
            .into_iter()
            .chain([BACKEND_VARIABLE])
            .map(str::to_owned)
            .chain(locale)
            .filter_map(|name| env.var_os(&name).map(|value| (name, value)))
            .collect();
        let paths = PATH_VARIABLES
            .into_iter()
            .filter_map(|name| env.var_os(name).map(|value| (name, value)))
            .collect();
        Self {
            path: env.var_os("PATH"),
            plain,
            paths,
        }
    }

    fn path_entries(&self) -> impl Iterator<Item = PathBuf> {
        self.path
            .iter()
            .flat_map(std::env::split_paths)
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// The first `keyring` of `PATH` that, with its entry and its target, lies outside
    /// `workspace`.
    fn program(&self, workspace: &Workspace) -> Option<PathBuf> {
        let file = if cfg!(windows) {
            "keyring.exe"
        } else {
            "keyring"
        };
        self.path_entries()
            .filter(|dir| dir.is_absolute() && !workspace.excludes(dir))
            .map(|dir| dir.join(file))
            .find(|candidate| {
                is_executable(candidate)
                    && !workspace.contains(candidate)
                    && std::fs::canonicalize(candidate).is_ok_and(|target| {
                        target
                            .parent()
                            .is_some_and(|dir| dir.is_absolute() && !workspace.excludes(dir))
                    })
            })
    }

    /// The run of `program`, seeing nothing but what is kept here and lies outside `workspace`.
    fn command(&self, program: &Path, home: &Path, workspace: &Workspace) -> Command {
        let mut command = Command::new(program);
        command.env_clear().current_dir(home);
        let entries = self
            .path_entries()
            .filter(|dir| dir.is_absolute() && !workspace.excludes(dir));
        if let Ok(path) = std::env::join_paths(entries) {
            command.env("PATH", path);
        }
        command.envs(self.plain.iter().map(|(name, value)| (name, value)));
        let outside = |value: &OsStr| {
            std::env::split_paths(value)
                .all(|path| path.is_absolute() && !workspace.contains(&path))
        };
        command.envs(
            self.paths
                .iter()
                .filter(|(_, value)| outside(value))
                .map(|(name, value)| (name, value)),
        );
        command.env("PYTHONIOENCODING", "utf-8");
        command
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// What one question about a login came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyringAnswer {
    Found(IndexLogin),
    /// The program has no entry for the name.
    NoEntry,
    /// The operator's keyring is locked or refused access.
    Locked,
    /// No `keyring` program may run here.
    NoProgram,
    /// The program could not be started, failed, or did not answer in time.
    Failed,
    /// The index refused what the program gave, and it is not asked again yet.
    Rejected,
}

/// What `keyring` is asked about: a service name, and the user when one is known.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct KeyringKey {
    pub(crate) service: String,
    pub(crate) user: Option<Redacted>,
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

/// Runs the `keyring` of `environment` once for `key`, for at most [`RUN_TIMEOUT`].
pub(crate) async fn run(
    environment: KeyringEnvironment,
    workspace: Arc<Workspace>,
    key: KeyringKey,
) -> KeyringAnswer {
    run_within(environment, workspace, key, RUN_TIMEOUT).await
}

/// Neither stream of the program is ever logged.
async fn run_within(
    environment: KeyringEnvironment,
    workspace: Arc<Workspace>,
    key: KeyringKey,
    timeout: Duration,
) -> KeyringAnswer {
    let user = key.user.as_ref().map(Redacted::expose_secret);
    let (Some(program), Some(home)) = (environment.program(&workspace), workspace.home()) else {
        tracing::debug!("no usable keyring program outside the workspace");
        return KeyringAnswer::NoProgram;
    };
    let mut command = environment.command(&program, home, &workspace);
    match user {
        Some(user) => command.args(["get", &key.service, user]),
        None => command.args(["--mode=creds", "--output=json", "get", &key.service]),
    };
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let Ok(mut child) = child else {
        tracing::warn!("the keyring program could not be started");
        return KeyringAnswer::Failed;
    };
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let finished = tokio::time::timeout(timeout, async {
        let (stdout, stderr) = futures::future::join(capped(stdout), capped(stderr)).await;
        (child.wait().await, stdout, stderr)
    });
    let Ok((Ok(status), Some(stdout), Some(stderr))) = finished.await else {
        return KeyringAnswer::Failed;
    };
    let mentions_lock = String::from_utf8_lossy(&stderr).contains("KeyringLocked");
    match status.code() {
        Some(0) => parse(&stdout, user),
        _ if mentions_lock => KeyringAnswer::Locked,
        Some(1) if stderr.is_empty() => KeyringAnswer::NoEntry,
        _ => KeyringAnswer::Failed,
    }
}

/// The whole of `stream`, `None` when it fails or exceeds [`MAX_OUTPUT_BYTES`].
async fn capped(stream: Option<impl AsyncRead + Unpin>) -> Option<Zeroizing<Vec<u8>>> {
    let mut output = Zeroizing::new(Vec::new());
    let mut limited = stream?.take(MAX_OUTPUT_BYTES + 1);
    limited.read_to_end(&mut output).await.ok()?;
    (limited.limit() > 0).then_some(output)
}

/// The login a successful run printed: the password of `user`, else a JSON pair.
fn parse(stdout: &[u8], user: Option<&str>) -> KeyringAnswer {
    let found = |user: &str, password: &str| {
        KeyringAnswer::Found(IndexLogin::new(
            Redacted::new(user.to_owned()),
            Some(Redacted::new(password.to_owned())),
        ))
    };
    if let Some(user) = user {
        let Ok(text) = std::str::from_utf8(stdout) else {
            return KeyringAnswer::Failed;
        };
        let password = text.trim_end_matches(['\r', '\n']);
        if password.is_empty() {
            return KeyringAnswer::NoEntry;
        }
        return found(user, password);
    }
    serde_json::from_slice::<Credentials>(stdout).map_or(KeyringAnswer::Failed, |credentials| {
        let (username, password) = (
            Zeroizing::new(credentials.username),
            Zeroizing::new(credentials.password),
        );
        found(&username, &password)
    })
}

#[derive(Debug)]
enum State {
    Idle,
    Running(watch::Receiver<Option<KeyringAnswer>>),
    Found(IndexLogin),
    Absent {
        until: Instant,
    },
    /// A run gave no login the index accepts.
    Unproductive {
        until: Instant,
        answer: Unproductive,
    },
    Locked,
}

/// The answer of a run under way, [`KeyringAnswer::Failed`] once `cutoff` passes.
async fn wait(
    mut running: watch::Receiver<Option<KeyringAnswer>>,
    cutoff: Option<Instant>,
) -> KeyringAnswer {
    let answered = running.wait_for(Option::is_some);
    let answer = match cutoff {
        Some(cutoff) => tokio::time::timeout_at(cutoff, answered)
            .await
            .ok()
            .and_then(Result::ok),
        None => answered.await.ok(),
    };
    answer
        .and_then(|answer| answer.clone())
        .unwrap_or(KeyringAnswer::Failed)
}

/// What the last run that counts against [`MAX_UNPRODUCTIVE_RUNS`] came to.
#[derive(Debug, Clone, Copy)]
enum Unproductive {
    Failed,
    Rejected,
}

impl Unproductive {
    const fn answer(self) -> KeyringAnswer {
        match self {
            Self::Failed => KeyringAnswer::Failed,
            Self::Rejected => KeyringAnswer::Rejected,
        }
    }
}

#[derive(Debug)]
struct Entry {
    state: State,
    unproductive: u32,
    absent_retry: Duration,
    recheck: Recheck,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            state: State::Idle,
            unproductive: 0,
            absent_retry: FIRST_RETRY,
            recheck: Recheck::default(),
        }
    }
}

fn retry_after(unproductive: u32) -> Duration {
    FIRST_RETRY.saturating_mul(1 << unproductive.saturating_sub(1).min(MAX_UNPRODUCTIVE_RUNS))
}

/// Where a run made because a page was refused stands.
#[derive(Debug, Default)]
enum RecheckRun {
    #[default]
    None,
    /// To be made before the login is next used.
    Due,
    Running(watch::Receiver<Option<KeyringAnswer>>),
    /// The keyring refused to unlock, so no such run follows.
    Locked,
}

/// The runs made because a page was refused. The held login stays unless one of them returns
/// another, since the page may just not be this user's.
#[derive(Debug, Default)]
struct Recheck {
    run: RecheckRun,
    /// The login the last one was made for, until a page is accepted: given again, it is current.
    of: Option<IndexLogin>,
    not_before: Option<Instant>,
    /// Runs since a page was last accepted.
    runs: u32,
}

impl Recheck {
    /// Whether a page refused to `login` is worth another run.
    fn is_worth_it(&self, login: &IndexLogin, now: Instant) -> bool {
        matches!(self.run, RecheckRun::None)
            && self.of.as_ref() != Some(login)
            && self.runs < MAX_UNPRODUCTIVE_RUNS
            && self.not_before.is_none_or(|not_before| now >= not_before)
    }
}

/// The answers of `keyring` for this process: at most one run per key at a time, and fewer runs
/// the longer none gives a login the index accepts.
#[derive(Default)]
pub(crate) struct KeyringCache {
    entries: Mutex<HashMap<KeyringKey, Entry>>,
}

/// The keys hold index URLs, so only their number is shown.
impl std::fmt::Debug for KeyringCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringCache")
            .field("keys", &self.with_entries(|entries| entries.len()))
            .finish()
    }
}

impl KeyringCache {
    fn with_entries<T>(&self, read: impl FnOnce(&mut HashMap<KeyringKey, Entry>) -> T) -> T {
        read(&mut self.entries.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The login already found for `key`, without asking.
    pub(crate) fn found(&self, key: &KeyringKey) -> Option<IndexLogin> {
        self.with_entries(|entries| match entries.get(key) {
            Some(Entry {
                state: State::Found(login),
                ..
            }) => Some(login.clone()),
            _ => None,
        })
    }

    /// The answer for `key`, running `ask` when none is held and another run is due.
    ///
    /// A caller waits until `cutoff` and then gets [`KeyringAnswer::Failed`], while the run goes
    /// on for the next one.
    pub(crate) async fn lookup<F>(
        self: &Arc<Self>,
        key: &KeyringKey,
        cutoff: Option<Instant>,
        ask: impl FnOnce() -> F,
    ) -> KeyringAnswer
    where
        F: Future<Output = KeyringAnswer> + Send + 'static,
    {
        match self.start(key, ask) {
            Ok(answer) => answer,
            Err(running) => wait(running, cutoff).await,
        }
    }

    /// The login held for `key`, after the run a refused page made due, if any.
    ///
    /// A caller waits until `cutoff` and then gets the login held so far, while the run goes on.
    pub(crate) async fn current<F>(
        self: &Arc<Self>,
        key: &KeyringKey,
        cutoff: Option<Instant>,
        ask: impl FnOnce() -> F,
    ) -> Option<IndexLogin>
    where
        F: Future<Output = KeyringAnswer> + Send + 'static,
    {
        if let Some(running) = self.start_recheck(key, ask) {
            wait(running, cutoff).await;
        }
        self.found(key)
    }

    /// The run to wait for before using the login of `key`, started when one is due.
    fn start_recheck<F>(
        self: &Arc<Self>,
        key: &KeyringKey,
        ask: impl FnOnce() -> F,
    ) -> Option<watch::Receiver<Option<KeyringAnswer>>>
    where
        F: Future<Output = KeyringAnswer> + Send + 'static,
    {
        self.with_entries(|entries| {
            let entry = entries.get_mut(key)?;
            match &entry.recheck.run {
                RecheckRun::Running(running) => return Some(running.clone()),
                RecheckRun::Due => {}
                RecheckRun::None | RecheckRun::Locked => return None,
            }
            // A pause or an accepted page since then leaves nothing to ask about.
            if !matches!(&entry.state, State::Found(held) if Some(held) == entry.recheck.of.as_ref())
            {
                entry.recheck.run = RecheckRun::None;
                return None;
            }
            let running = self.spawn_run(key, ask(), Self::finish_recheck);
            entry.recheck.run = RecheckRun::Running(running.clone());
            Some(running)
        })
    }

    /// Runs `ask` to its end whoever stops waiting, records its answer with `finish`, then
    /// publishes it.
    fn spawn_run(
        self: &Arc<Self>,
        key: &KeyringKey,
        ask: impl Future<Output = KeyringAnswer> + Send + 'static,
        finish: fn(&Self, &KeyringKey, &KeyringAnswer),
    ) -> watch::Receiver<Option<KeyringAnswer>> {
        let (answer, running) = watch::channel(None);
        let (cache, key) = (Arc::clone(self), key.clone());
        tokio::spawn(async move {
            let found = ask.await;
            finish(&cache, &key, &found);
            answer.send_replace(Some(found));
        });
        running
    }

    /// The answer held for `key`, else the run to wait for, started when none is under way.
    fn start<F>(
        self: &Arc<Self>,
        key: &KeyringKey,
        ask: impl FnOnce() -> F,
    ) -> Result<KeyringAnswer, watch::Receiver<Option<KeyringAnswer>>>
    where
        F: Future<Output = KeyringAnswer> + Send + 'static,
    {
        self.with_entries(|entries| {
            let entry = entries.entry(key.clone()).or_default();
            let now = Instant::now();
            // One process at a time: a recheck under way answers for a login dropped meanwhile.
            if !matches!(entry.state, State::Found(_))
                && let RecheckRun::Running(running) = &entry.recheck.run
            {
                return Err(running.clone());
            }
            match &entry.state {
                State::Found(login) => return Ok(KeyringAnswer::Found(login.clone())),
                State::Absent { until } if now < *until => return Ok(KeyringAnswer::NoEntry),
                State::Unproductive { until, answer }
                    if now < *until || entry.unproductive >= MAX_UNPRODUCTIVE_RUNS =>
                {
                    return Ok(answer.answer());
                }
                State::Locked => return Ok(KeyringAnswer::Locked),
                State::Running(running) => return Err(running.clone()),
                State::Idle | State::Absent { .. } | State::Unproductive { .. } => {}
            }
            let running = self.spawn_run(key, ask(), Self::finish);
            entry.state = State::Running(running.clone());
            Err(running)
        })
    }

    fn finish(&self, key: &KeyringKey, answer: &KeyringAnswer) {
        self.with_entries(|entries| {
            let entry = entries.entry(key.clone()).or_default();
            let now = Instant::now();
            entry.state = match answer {
                KeyringAnswer::Found(login) => State::Found(login.clone()),
                KeyringAnswer::NoEntry => {
                    let until = now + entry.absent_retry;
                    entry.absent_retry = (entry.absent_retry * 2).min(MAX_ABSENT_RETRY);
                    State::Absent { until }
                }
                KeyringAnswer::Locked => State::Locked,
                // No process ran.
                KeyringAnswer::NoProgram => State::Idle,
                KeyringAnswer::Failed | KeyringAnswer::Rejected => {
                    entry.unproductive += 1;
                    State::Unproductive {
                        until: now + retry_after(entry.unproductive),
                        answer: Unproductive::Failed,
                    }
                }
            };
        });
    }

    /// The index refused `login`: it is dropped, and asked for again at once the first time.
    pub(crate) fn rejected(&self, key: &KeyringKey, login: &IndexLogin) {
        self.with_entries(|entries| {
            let Some(entry) = entries.get_mut(key) else {
                return;
            };
            if !matches!(&entry.state, State::Found(held) if held == login) {
                return;
            }
            if matches!(entry.recheck.run, RecheckRun::Due) {
                entry.recheck.run = RecheckRun::None;
            }
            entry.unproductive += 1;
            entry.state = if entry.unproductive == 1 {
                State::Idle
            } else {
                State::Unproductive {
                    until: Instant::now() + retry_after(entry.unproductive - 1),
                    answer: Unproductive::Rejected,
                }
            };
        });
    }

    /// The index refused `login` for one page: the program is to be run once more, since the
    /// login may be old, at most once in [`PAGE_RECHECK`] and not for a login it has just given
    /// again. The login stays held.
    pub(crate) fn refused_a_page(&self, key: &KeyringKey, login: &IndexLogin) {
        let now = Instant::now();
        self.with_entries(|entries| {
            if let Some(entry) = entries.get_mut(key)
                && matches!(&entry.state, State::Found(held) if held == login)
                && entry.recheck.is_worth_it(login, now)
            {
                entry.recheck = Recheck {
                    run: RecheckRun::Due,
                    of: Some(login.clone()),
                    not_before: Some(now + PAGE_RECHECK),
                    runs: entry.recheck.runs + 1,
                };
            }
        });
    }

    /// Replaces the held login only with a different one: a failed run takes nothing away.
    fn finish_recheck(&self, key: &KeyringKey, answer: &KeyringAnswer) {
        self.with_entries(|entries| {
            let Some(entry) = entries.get_mut(key) else {
                return;
            };
            entry.recheck.run = match answer {
                KeyringAnswer::Locked => RecheckRun::Locked,
                KeyringAnswer::Found(_)
                | KeyringAnswer::NoEntry
                | KeyringAnswer::NoProgram
                | KeyringAnswer::Failed
                | KeyringAnswer::Rejected => RecheckRun::None,
            };
            if let KeyringAnswer::Found(login) = answer
                && entry.recheck.of.as_ref() != Some(login)
            {
                entry.state = State::Found(login.clone());
            }
        });
    }

    /// The index took `login`, so its runs count from the start again.
    pub(crate) fn accepted(&self, key: &KeyringKey, login: &IndexLogin) {
        self.with_entries(|entries| {
            if let Some(entry) = entries.get_mut(key)
                && matches!(&entry.state, State::Found(held) if held == login)
            {
                entry.unproductive = 0;
                entry.recheck.of = None;
                entry.recheck.runs = 0;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    #[cfg(unix)]
    use crate::config_trust::{EnvPath, OperatorEnvVar, OperatorPath};
    use crate::net_policy::MapEnv;
    #[cfg(unix)]
    use crate::operator_routing::WorkspaceFolders;

    fn key() -> KeyringKey {
        KeyringKey {
            service: "https://mirror.corp.invalid/simple".into(),
            user: None,
        }
    }

    fn login(password: &str) -> IndexLogin {
        IndexLogin::new(
            Redacted::new("u".into()),
            Some(Redacted::new(password.into())),
        )
    }

    /// Asks `cache` once, counting the runs in `runs`, each answering `answer`.
    async fn ask(
        cache: &Arc<KeyringCache>,
        runs: &Arc<AtomicU32>,
        answer: KeyringAnswer,
    ) -> KeyringAnswer {
        let runs = Arc::clone(runs);
        cache
            .lookup(&key(), None, move || async move {
                runs.fetch_add(1, Ordering::Relaxed);
                answer
            })
            .await
    }

    async fn after(duration: Duration) {
        tokio::time::advance(duration).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_program_that_always_fails_runs_five_times_and_no_more() {
        let (cache, runs) = (
            Arc::new(KeyringCache::default()),
            Arc::<AtomicU32>::default(),
        );
        for wait_minutes in [5, 10, 20, 40, 80, 1000, 1000] {
            ask(&cache, &runs, KeyringAnswer::Failed).await;
            let held = runs.load(Ordering::Relaxed);
            after(Duration::from_secs(wait_minutes * 60 - 1)).await;
            ask(&cache, &runs, KeyringAnswer::Failed).await;
            assert_eq!(runs.load(Ordering::Relaxed), held, "{wait_minutes}");
            after(Duration::from_secs(1)).await;
        }
        assert_eq!(runs.load(Ordering::Relaxed), MAX_UNPRODUCTIVE_RUNS);
    }

    #[tokio::test(start_paused = true)]
    async fn an_index_rejecting_every_login_costs_five_runs() {
        let (cache, runs) = (
            Arc::new(KeyringCache::default()),
            Arc::<AtomicU32>::default(),
        );
        for _ in 0..20 {
            if let KeyringAnswer::Found(found) =
                ask(&cache, &runs, KeyringAnswer::Found(login("a"))).await
            {
                cache.rejected(&key(), &found);
            }
            after(Duration::from_hours(2)).await;
        }
        assert_eq!(runs.load(Ordering::Relaxed), MAX_UNPRODUCTIVE_RUNS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_login_is_asked_for_again_at_once_and_an_accepted_one_resets() {
        let (cache, runs) = (
            Arc::new(KeyringCache::default()),
            Arc::<AtomicU32>::default(),
        );
        for round in 0..10_u32 {
            let token = format!("t{round}");
            let found = ask(&cache, &runs, KeyringAnswer::Found(login(&token))).await;
            assert_eq!(found, KeyringAnswer::Found(login(&token)));
            cache.accepted(&key(), &login(&token));
            assert_eq!(cache.found(&key()), Some(login(&token)));
            cache.rejected(&key(), &login(&token));
        }
        assert_eq!(runs.load(Ordering::Relaxed), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_entry_is_asked_for_again_ever_less_often_and_never_given_up() {
        let (cache, runs) = (
            Arc::new(KeyringCache::default()),
            Arc::<AtomicU32>::default(),
        );
        for wait_minutes in [5, 10, 20, 40, 60, 60, 60, 60] {
            let held = runs.load(Ordering::Relaxed);
            ask(&cache, &runs, KeyringAnswer::NoEntry).await;
            assert_eq!(runs.load(Ordering::Relaxed), held + 1, "{wait_minutes}");
            after(Duration::from_secs(wait_minutes * 60 - 1)).await;
            ask(&cache, &runs, KeyringAnswer::NoEntry).await;
            assert_eq!(runs.load(Ordering::Relaxed), held + 1, "{wait_minutes}");
            after(Duration::from_secs(1)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_locked_keyring_is_not_asked_again() {
        let (cache, runs) = (
            Arc::new(KeyringCache::default()),
            Arc::<AtomicU32>::default(),
        );
        for _ in 0..3 {
            assert_eq!(
                ask(&cache, &runs, KeyringAnswer::Locked).await,
                KeyringAnswer::Locked
            );
            after(Duration::from_hours(24)).await;
        }
        assert_eq!(runs.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_gives_up_at_its_cutoff_and_the_next_one_gets_the_answer() {
        let cache = Arc::new(KeyringCache::default());
        let runs = Arc::new(AtomicU32::new(0));
        let slow = || {
            let runs = Arc::clone(&runs);
            async move {
                runs.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(30)).await;
                KeyringAnswer::Found(login("slow"))
            }
        };

        let cutoff = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            cache.lookup(&key(), Some(cutoff), slow).await,
            KeyringAnswer::Failed
        );
        assert_eq!(
            cache.lookup(&key(), None, slow).await,
            KeyringAnswer::Found(login("slow"))
        );
        assert_eq!(runs.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_at_once_share_one_run_per_service_and_user() {
        let cache = Arc::new(KeyringCache::default());
        let runs = Arc::new(AtomicU32::new(0));
        let keys = [
            key(),
            KeyringKey {
                user: Some(Redacted::new("other".into())),
                ..key()
            },
            KeyringKey {
                service: "mirror.corp.invalid".into(),
                ..key()
            },
        ];

        let lookups = keys.iter().cycle().take(5 * keys.len()).map(|key| {
            let runs = Arc::clone(&runs);
            cache.lookup(key, None, move || async move {
                runs.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(1)).await;
                KeyringAnswer::NoEntry
            })
        });
        let answers = futures::future::join_all(lookups).await;

        assert_eq!(runs.load(Ordering::Relaxed), 3);
        assert_eq!(answers, vec![KeyringAnswer::NoEntry; 15]);
    }

    #[test]
    fn the_output_of_both_modes_is_read() {
        assert_eq!(
            parse(b"pw\r\n", Some("u")),
            KeyringAnswer::Found(login("pw"))
        );
        assert_eq!(
            parse(br#"{"username":"u","password":"pw"}"#, None),
            KeyringAnswer::Found(login("pw"))
        );
        assert_eq!(parse(b"\n", Some("u")), KeyringAnswer::NoEntry);
        assert_eq!(parse(b"pw", None), KeyringAnswer::Failed);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_locked_keyring_a_missing_entry_and_a_failure_are_told_apart() {
        use std::os::unix::fs::PermissionsExt;

        for (body, expected) in [
            (
                "echo 'keyring.errors.KeyringLocked: x' >&2; exit 1",
                KeyringAnswer::Locked,
            ),
            ("exit 1", KeyringAnswer::NoEntry),
            ("echo boom >&2; exit 1", KeyringAnswer::Failed),
        ] {
            let root = tempfile::tempdir().unwrap();
            let bin = root.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            let program = bin.join("keyring");
            std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            let environment = KeyringEnvironment::capture(
                &MapEnv::new().with_var("PATH", &bin.display().to_string()),
            );
            let folders = WorkspaceFolders::default();
            folders.set(vec![root.path().join("project")]);
            let workspace = folders
                .workspace(Some(&operator_path(root.path())))
                .unwrap();

            let answer = run_within(environment, workspace, key(), Duration::from_secs(30)).await;

            assert_eq!(answer, expected, "{body}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_program_that_hangs_is_given_up_and_killed() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let pid = root.path().join("pid");
        let program = bin.join("keyring");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nexec /bin/sleep 600\n",
                pid.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let environment = KeyringEnvironment::capture(
            &MapEnv::new().with_var("PATH", &bin.display().to_string()),
        );
        let folders = WorkspaceFolders::default();
        folders.set(vec![root.path().join("project")]);
        let workspace = folders
            .workspace(Some(&operator_path(root.path())))
            .unwrap();

        let answer = run_within(environment, workspace, key(), Duration::from_secs(5)).await;

        assert_eq!(answer, KeyringAnswer::Failed);
        let pid = std::fs::read_to_string(pid).unwrap().trim().to_owned();
        let alive = || {
            std::process::Command::new("/bin/kill")
                .args(["-0", &pid])
                .output()
                .unwrap()
                .status
                .success()
        };
        let gone = tokio::time::timeout(Duration::from_secs(10), async {
            while alive() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        gone.await.expect("the program was killed");
    }

    #[cfg(unix)]
    fn operator_path(path: &Path) -> OperatorPath {
        let env = MapEnv::new().with_var("XDG_CONFIG_HOME", &path.display().to_string());
        match OperatorPath::from_env(&env, OperatorEnvVar::XdgConfigHome) {
            EnvPath::Path(path) => path,
            EnvPath::Unset | EnvPath::Ignored => panic!("{} is absolute", path.display()),
        }
    }

    #[test]
    fn only_the_listed_variables_are_kept() {
        let env = MapEnv::new()
            .with_var("HOME", "/h")
            .with_var("LC_ALL", "C")
            .with_var("PYTHONPATH", "/p")
            .with_var("GITHUB_TOKEN", "t")
            .with_var("HTTPS_PROXY", "http://u:s3cr3t@proxy.example")
            .with_var("SSL_CERT_FILE", "/etc/ca.pem");

        let kept = KeyringEnvironment::capture(&env);

        let mut names: Vec<_> = kept.plain.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["HOME", "HTTPS_PROXY", "LC_ALL"]);
        assert_eq!(kept.paths.len(), 1);
        assert!(!format!("{kept:?}").contains("s3cr3t"));
    }
}
