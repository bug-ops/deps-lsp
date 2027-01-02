//! The login one operator index is sent, settled for each request (#2666).

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use tokio::time::Instant;
use url::{Position, Url};

use super::OperatorIndex;
use super::access::{LoginAccess, LoginPrompts};
use super::keyring::{self, KeyringAnswer, KeyringKey};
use super::login::{
    AuthenticatePolicy, CredentialSources, IndexLogin, KeyringUse, LoginScope, NetrcSource,
};
use super::verdicts::{Delivery, Heard};
use crate::cache::{CredentialHeader, RequestAuth};
use crate::mtime_cache::MAX_CACHED_FILE_BYTES;
use crate::net_policy::TrustedPrefix;
use crate::netrc::{DefaultEntry, Netrc, NetrcError, NetrcFlavor};
use crate::redact::RedactedUrl;
use crate::secret::Redacted;
use crate::{DepsError, FetchDeadline, HttpCache, Result, fs_probe};

/// Why a login kept an index from being read. A lookup reports the greatest it met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Refusal {
    /// The index refused access and no login was found.
    NoLogin,
    /// The index refused the user name or token of its URL, sent without a password because
    /// none was found.
    NameRefused,
    /// Like [`Self::NoLogin`], with the keyring a tool uses by default left unasked.
    KeyringSkipped,
    /// Like [`Self::NameRefused`], with that keyring left unasked.
    NameRefusedKeyringSkipped,
    /// netrc or the keyring could not be read.
    LoginUnavailable,
    /// The index refused the login found for it.
    LoginRejected,
}

/// What the requests of one lookup share.
#[derive(Debug, Clone)]
struct Lookup {
    cutoff: Option<Instant>,
    refusal: Arc<Mutex<Option<Refusal>>>,
}

tokio::task_local! {
    static LOOKUP: Lookup;
}

/// Runs one lookup whose caller gives up at `deadline`, and says why a login failed it.
pub(super) async fn observed<F: Future>(
    deadline: Option<FetchDeadline>,
    lookup: F,
) -> (F::Output, Option<Refusal>) {
    let shared = Lookup {
        cutoff: deadline.map(FetchDeadline::lookup_cutoff),
        refusal: Arc::default(),
    };
    let refusal = Arc::clone(&shared.refusal);
    let output = LOOKUP.scope(shared, lookup).await;
    let refusal = *refusal.lock().unwrap_or_else(PoisonError::into_inner);
    (output, refusal)
}

fn report(refusal: Refusal) {
    // Outside a lookup nothing is noticed.
    let _ = LOOKUP.try_with(|lookup| {
        let mut held = lookup
            .refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *held = (*held).max(Some(refusal));
    });
}

/// The login a request carries, and where it came from.
enum Sent {
    Nothing,
    Own(IndexLogin),
    Netrc(IndexLogin),
    Keyring(KeyringKey, IndexLogin),
}

impl Sent {
    const fn login(&self) -> Option<&IndexLogin> {
        match self {
            Self::Nothing => None,
            Self::Own(login) | Self::Netrc(login) | Self::Keyring(_, login) => Some(login),
        }
    }
}

/// What is settled before a request.
struct Settled {
    sent: Sent,
    netrc_unavailable: bool,
}

impl From<Sent> for Settled {
    fn from(sent: Sent) -> Self {
        Self {
            sent,
            netrc_unavailable: false,
        }
    }
}

/// What netrc says about an index.
enum NetrcAnswer {
    Login(IndexLogin),
    Missing,
    Unavailable,
}

/// One netrc file as read.
pub(super) type NetrcFile = std::result::Result<Netrc, NetrcError>;

fn parse_netrc(content: &str) -> NetrcFile {
    Netrc::parse(
        content,
        NetrcFlavor::File {
            default_entry: DefaultEntry::Honor,
        },
    )
}

fn sets_nothing(content: &str) -> bool {
    content
        .lines()
        .map(str::trim_start)
        .all(|line| line.is_empty() || line.starts_with('#'))
}

/// What a netrc that cannot be read does to a request.
#[derive(Debug, Clone, Copy, Default)]
pub(super) enum UnreadableNetrc {
    /// The index is asked without a login, as pip and uv do.
    #[default]
    AskWithout,
    /// No request is made: the answer of an index in a search decides whether the next one
    /// hears the name.
    Refuse,
}

/// The logins of one index and where to look for them.
#[derive(Clone)]
pub(super) struct IndexCredentials {
    url: String,
    own: Option<IndexLogin>,
    /// Tried after a refusal when no other source has a login.
    last: Option<IndexLogin>,
    /// The URL as `keyring` may hold it, the likelier spelling first.
    spellings: [String; 2],
    sources: CredentialSources,
    /// Without it nothing is sent.
    access: Option<LoginAccess>,
    pub(super) unreadable_netrc: UnreadableNetrc,
}

/// The URL may hold a secret in its path.
impl std::fmt::Debug for IndexCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexCredentials").finish_non_exhaustive()
    }
}

impl IndexCredentials {
    pub(super) fn new(index: &OperatorIndex, access: Option<LoginAccess>) -> Self {
        Self {
            url: index.expose_url().to_owned(),
            own: index.own_login(),
            last: index.last_login(),
            spellings: index.url_spellings(),
            sources: index.sources().clone(),
            access,
            unreadable_netrc: UnreadableNetrc::default(),
        }
    }

    /// Fetches `url`, which `origin` permits, with the login the index has.
    pub(super) async fn fetch(
        &self,
        cache: &HttpCache,
        url: &str,
        origin: &TrustedPrefix,
        accept: Option<&'static str>,
    ) -> Result<Bytes> {
        // Boxed: every caller of a lookup would otherwise carry several copies of it.
        let send = |login: Option<IndexLogin>| {
            Box::pin(async move {
                let header = login.as_ref().map(IndexLogin::header);
                let auth = header.as_ref().map_or(RequestAuth::ANONYMOUS, |header| {
                    RequestAuth::credential(CredentialHeader::Authorization(header), origin)
                });
                cache
                    .get_cached_trusted_origin(url, origin, auth, accept)
                    .await
            })
        };
        let Some(access) = &self.access else {
            return send(None).await;
        };
        let offline = cache.is_offline();
        let Settled {
            mut sent,
            netrc_unavailable,
        } = match self.settle(access, offline).await {
            Ok(settled) => settled,
            // Offline nothing is asked anyway, so the offline error is the true one.
            Err(_) if offline => Sent::Nothing.into(),
            Err(refusal) => {
                report(refusal);
                // Nothing was asked: to the caller the index refused access all the same.
                return Err(no_access(url));
            }
        };

        // A page or a login this index refused lately is not sent again.
        let attempt = |login: Option<IndexLogin>| async move {
            let Some(login) = login else {
                return Delivery::Answered(send(None).await);
            };
            if offline {
                return Delivery::Answered(send(Some(login)).await);
            }
            access
                .verdicts
                .send(&self.url, url, &login, heard, send(Some(login.clone())))
                .await
        };

        let mut delivery = attempt(sent.login().cloned()).await;
        if !offline && refuses(&delivery) {
            match self.login_after_refusal(access, &sent, &delivery).await {
                Ok(Some(next)) => {
                    delivery = attempt(next.login().cloned()).await;
                    sent = next;
                }
                Ok(None) => {}
                // The first answer stands, and this says why no other login followed it.
                Err(refusal) => report(refusal),
            }
        }
        if !offline && refuses(&delivery) {
            Self::note_refused(access, &sent, &delivery);
        }
        let result = match delivery {
            Delivery::Answered(result) | Delivery::Paused(result) => result,
            // To the caller the index refused access all the same.
            Delivery::Withheld => Err(no_access(url)),
        };
        self.judge(
            access,
            status(&result),
            result.is_ok(),
            &sent,
            netrc_unavailable,
        );
        result
    }

    /// Tells the keyring what the index made of a refused login it gave.
    fn note_refused(access: &LoginAccess, sent: &Sent, delivery: &Delivery<Result<Bytes>>) {
        let Sent::Keyring(key, login) = sent else {
            return;
        };
        match delivery {
            Delivery::Withheld => {}
            Delivery::Answered(_) => access.keyring.refused_a_page(key, login),
            Delivery::Paused(_) => access.keyring.rejected(key, login),
        }
    }

    /// Records what the index made of `sent`.
    fn judge(
        &self,
        access: &LoginAccess,
        status: Option<u16>,
        answered: bool,
        sent: &Sent,
        netrc_unavailable: bool,
    ) {
        if answered {
            if let Sent::Keyring(key, login) = sent {
                access.keyring.accepted(key, login);
            }
            return;
        }
        if !matches!(status, Some(401 | 403)) {
            return;
        }
        // A user name without a password may be a token or lack its password, so it is no full
        // login: what kept a password from being found stays the cause.
        let skipped = self.skips_default_keyring(access);
        report(match sent {
            Sent::Netrc(_) | Sent::Keyring(..) => Refusal::LoginRejected,
            Sent::Own(login) if login.has_password() => Refusal::LoginRejected,
            Sent::Own(_) | Sent::Nothing if netrc_unavailable => Refusal::LoginUnavailable,
            Sent::Own(_) if skipped => Refusal::NameRefusedKeyringSkipped,
            Sent::Own(_) => Refusal::NameRefused,
            Sent::Nothing if skipped => Refusal::KeyringSkipped,
            Sent::Nothing => Refusal::NoLogin,
        });
    }

    fn skips_default_keyring(&self, access: &LoginAccess) -> bool {
        self.sources.authenticate != AuthenticatePolicy::Never
            && self.sources.keyring == KeyringUse::ByDefault
            && access.prompts == LoginPrompts::Unanswerable
    }

    /// The login for the first request, or why none is made.
    ///
    /// A login written out in full is used as it is. A user name alone takes its password from
    /// netrc, then from `keyring`, and is sent with an empty one when neither has it.
    async fn settle(
        &self,
        access: &LoginAccess,
        offline: bool,
    ) -> std::result::Result<Settled, Refusal> {
        if self.sources.authenticate == AuthenticatePolicy::Never {
            return Ok(Sent::Nothing.into());
        }
        let user = match &self.own {
            Some(own) if own.has_password() => return Ok(Sent::Own(own.clone()).into()),
            own => own.as_ref().map(IndexLogin::user),
        };
        let netrc_unavailable = match self.netrc(access) {
            NetrcAnswer::Login(login) if user.is_none_or(|user| user == login.user()) => {
                return Ok(Sent::Netrc(login).into());
            }
            NetrcAnswer::Login(_) | NetrcAnswer::Missing => false,
            NetrcAnswer::Unavailable => match self.unreadable_netrc {
                UnreadableNetrc::AskWithout => true,
                UnreadableNetrc::Refuse => return Err(Refusal::LoginUnavailable),
            },
        };
        let required = self.sources.authenticate == AuthenticatePolicy::Always;
        let up_front = self.sources.keyring == KeyringUse::BeforeRequest && user.is_some();
        let mut found = self.held(access, user, offline).await;
        if found.is_none() && (required || up_front) && !offline {
            found = self.ask(access, user).await?;
        }
        match found {
            Some(sent) => Ok(sent.into()),
            None if required && netrc_unavailable => Err(Refusal::LoginUnavailable),
            None if required => Err(Refusal::NoLogin),
            None => Ok(Settled {
                sent: self.own.clone().map_or(Sent::Nothing, Sent::Own),
                netrc_unavailable,
            }),
        }
    }

    /// The login to try once more after the index answered `401` to `sent`: never the one it
    /// carried.
    async fn login_after_refusal(
        &self,
        access: &LoginAccess,
        sent: &Sent,
        delivery: &Delivery<Result<Bytes>>,
    ) -> std::result::Result<Option<Sent>, Refusal> {
        let next = match sent {
            Sent::Keyring(key, _) => {
                Self::note_refused(access, sent, delivery);
                match delivery {
                    Delivery::Answered(_) => self
                        .current(access, key)
                        .await
                        .map(|login| Sent::Keyring(key.clone(), login)),
                    Delivery::Withheld | Delivery::Paused(_) => None,
                }
            }
            // ASSUMPTION: a login the operator wrote out is final, so no other source replaces it.
            Sent::Netrc(_) => None,
            Sent::Own(login) if login.has_password() => None,
            Sent::Own(_) | Sent::Nothing
                if self.sources.authenticate == AuthenticatePolicy::Never =>
            {
                None
            }
            Sent::Own(_) | Sent::Nothing => {
                let asked = match self.sources.keyring {
                    KeyringUse::AfterRefusal | KeyringUse::ByDefault => {
                        let user = sent.login().map(IndexLogin::user);
                        self.ask(access, user).await?
                    }
                    KeyringUse::BeforeRequest | KeyringUse::Unset | KeyringUse::Disabled => None,
                };
                asked.or_else(|| self.last.clone().map(Sent::Own))
            }
        };
        Ok(next.filter(|next| next.login() != sent.login()))
    }

    /// The names `keyring` may hold the login under: the URL, its host, the URL with or
    /// without the trailing `/` it was not written with, then the further ones.
    fn services(&self) -> impl Iterator<Item = String> + '_ {
        let host = Url::parse(&self.url)
            .ok()
            .map(|url| url[Position::BeforeHost..Position::AfterPort].to_owned());
        let named = match self.sources.scope {
            LoginScope::Any => Some(&self.sources.services),
            LoginScope::HostBound => None,
        };
        let [url, respelled] = self.spellings.clone();
        std::iter::once(url)
            .chain(host)
            .chain(std::iter::once(respelled))
            .chain(named.into_iter().flatten().cloned())
    }

    fn keys<'a>(&'a self, user: Option<&'a str>) -> impl Iterator<Item = KeyringKey> + 'a {
        // A leading `-` would be read as an option of the program.
        let passable = |text: &str| !text.starts_with('-');
        self.services()
            .filter(move |service| passable(service) && user.is_none_or(passable))
            .map(move |service| KeyringKey {
                service,
                user: user.map(|user| Redacted::new(user.to_owned())),
            })
    }

    /// The keyring login an earlier request needed.
    async fn held(&self, access: &LoginAccess, user: Option<&str>, offline: bool) -> Option<Sent> {
        self.sources.environment.as_ref()?;
        let (key, login) = self.keys(user).find_map(|key| {
            let login = access.keyring.found(&key)?;
            Some((key, login))
        })?;
        // Offline starts no process.
        let login = if offline {
            login
        } else {
            self.current(access, &key).await?
        };
        Some(Sent::Keyring(key, login))
    }

    /// The login held for `key`, asked for again first when a refused page made that due.
    async fn current(&self, access: &LoginAccess, key: &KeyringKey) -> Option<IndexLogin> {
        let environment = self.sources.environment.as_ref()?;
        let Some(workspace) = access.folders.workspace(self.sources.home.as_ref()) else {
            return access.keyring.found(key);
        };
        access
            .keyring
            .current(key, cutoff(), || {
                keyring::run(environment.clone(), workspace, key.clone())
            })
            .await
    }

    /// The login `keyring` holds, `None` when it is not used or has none.
    async fn ask(
        &self,
        access: &LoginAccess,
        user: Option<&str>,
    ) -> std::result::Result<Option<Sent>, Refusal> {
        let Some(environment) = &self.sources.environment else {
            return Ok(None);
        };
        if self.skips_default_keyring(access) {
            return Ok(None);
        }
        let Some(workspace) = access.folders.workspace(self.sources.home.as_ref()) else {
            return Err(Refusal::LoginUnavailable);
        };
        let cutoff = cutoff();
        for key in self.keys(user) {
            let answer = access
                .keyring
                .lookup(&key, cutoff, || {
                    keyring::run(environment.clone(), workspace.clone(), key.clone())
                })
                .await;
            match answer {
                KeyringAnswer::Found(login) => return Ok(Some(Sent::Keyring(key, login))),
                KeyringAnswer::NoEntry => {}
                // Without the program a tool's default use of it finds nothing.
                KeyringAnswer::NoProgram if self.sources.keyring == KeyringUse::ByDefault => {}
                KeyringAnswer::NoProgram | KeyringAnswer::Locked | KeyringAnswer::Failed => {
                    return Err(Refusal::LoginUnavailable);
                }
                KeyringAnswer::Rejected => return Err(Refusal::LoginRejected),
            }
        }
        Ok(None)
    }

    fn netrc(&self, access: &LoginAccess) -> NetrcAnswer {
        let path = match &self.sources.netrc {
            None => return NetrcAnswer::Missing,
            Some(NetrcSource::Home(path)) => path,
            Some(NetrcSource::Variable(path)) => {
                let workspace = access.folders.workspace(self.sources.home.as_ref());
                if workspace.is_none_or(|workspace| workspace.contains(path)) {
                    return NetrcAnswer::Unavailable;
                }
                path
            }
        };
        match fs_probe::metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return NetrcAnswer::Missing;
            }
            Err(_) => return NetrcAnswer::Unavailable,
            Ok(_) => {}
        }
        let Some(file) = access.netrc.get_or_parse(path, parse_netrc) else {
            return NetrcAnswer::Unavailable;
        };
        let netrc = match file.as_ref() {
            Ok(netrc) => netrc,
            Err(NetrcError::NoMachines) => {
                let empty = fs_probe::read_to_string_capped(path, MAX_CACHED_FILE_BYTES)
                    .ok()
                    .flatten()
                    .is_some_and(|content| sets_nothing(&content));
                return if empty {
                    NetrcAnswer::Missing
                } else {
                    NetrcAnswer::Unavailable
                };
            }
            Err(NetrcError::DefaultNotLast) => return NetrcAnswer::Unavailable,
        };
        let found = Url::parse(&self.url).ok().and_then(|url| {
            let entry = match self.sources.scope {
                LoginScope::Any => netrc.login_for(&url),
                LoginScope::HostBound => netrc.host_login_for(&url),
            }?;
            Some(IndexLogin::new(
                entry.login().clone(),
                Some(entry.password().clone()),
            ))
        });
        found.map_or(NetrcAnswer::Missing, NetrcAnswer::Login)
    }
}

/// When the lookup under way stops waiting for `keyring`.
fn cutoff() -> Option<tokio::time::Instant> {
    LOOKUP.try_with(|lookup| lookup.cutoff).ok().flatten()
}

fn no_access(url: &str) -> DepsError {
    DepsError::HttpStatus {
        url: RedactedUrl::new(url),
        status: 401,
    }
}

fn status(result: &Result<Bytes>) -> Option<u16> {
    result.as_ref().err().and_then(DepsError::http_status)
}

fn heard(result: &Result<Bytes>) -> Heard {
    match status(result) {
        Some(401) => Heard::Refusal,
        Some(code) if code >= 500 => Heard::Nothing,
        Some(_) => Heard::Acceptance,
        None if result.is_ok() => Heard::Acceptance,
        None => Heard::Nothing,
    }
}

fn refuses(delivery: &Delivery<Result<Bytes>>) -> bool {
    match delivery {
        Delivery::Withheld => true,
        Delivery::Answered(result) | Delivery::Paused(result) => status(result) == Some(401),
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::*;
    use crate::config_trust::{EnvPath, OperatorEnvVar, OperatorPath};
    use crate::net_policy::MapEnv;
    use crate::operator_routing::WorkspaceFolders;
    use crate::secret::basic_auth_header;

    fn text(path: &Path) -> String {
        path.display().to_string()
    }

    /// A home, a project and a directory of programs, apart from each other.
    struct Machine {
        root: tempfile::TempDir,
        folders: WorkspaceFolders,
    }

    impl Machine {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            for dir in ["home", "project", "bin"] {
                std::fs::create_dir(root.path().join(dir)).unwrap();
            }
            Self {
                root,
                folders: WorkspaceFolders::default(),
            }
        }

        fn path(&self, relative: &str) -> std::path::PathBuf {
            self.root.path().join(relative)
        }

        fn home(&self) -> OperatorPath {
            let env = MapEnv::new().with_var("XDG_CONFIG_HOME", &text(&self.path("home")));
            match OperatorPath::from_env(&env, OperatorEnvVar::XdgConfigHome) {
                EnvPath::Path(home) => home,
                EnvPath::Unset | EnvPath::Ignored => panic!("the temporary path is absolute"),
            }
        }

        /// A `keyring` that counts its runs in `calls` and answers the `n`th with token `t<n>`.
        fn install_keyring(&self) {
            self.install_program(
                "n=0\nwhile read -r _; do n=$((n+1)); done < \"$calls\"\nprintf '{\"username\":\"u\",\"password\":\"t%s\"}' \"$n\"\n",
            );
        }

        /// A `keyring` that counts its runs in `calls` and always answers with token `t`.
        fn install_unchanging_keyring(&self) {
            self.install_program("printf '{\"username\":\"u\",\"password\":\"t\"}'\n");
        }

        fn install_program(&self, answer: &str) {
            let script = format!(
                "#!/bin/sh\ncalls='{}'\necho \"$@\" >> \"$calls\"\n{answer}",
                self.path("calls").display(),
            );
            let program = self.path("bin/keyring");
            std::fs::write(&program, script).unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn calls(&self) -> usize {
            std::fs::read_to_string(self.path("calls")).map_or(0, |calls| calls.lines().count())
        }

        fn credentials(&self, url: String, netrc: Option<&Path>) -> IndexCredentials {
            let mut env = MapEnv::new().with_var("PATH", &text(&self.path("bin")));
            if let Some(netrc) = netrc {
                env = env.with_var("NETRC", &text(netrc));
            }
            IndexCredentials {
                unreadable_netrc: UnreadableNetrc::default(),
                spellings: [url.clone(), format!("{url}/")],
                url,
                own: None,
                last: None,
                sources: CredentialSources::in_home(Some(&self.home()), LoginScope::Any)
                    .with_netrc(&env)
                    .with_keyring(KeyringUse::AfterRefusal, &env),
                access: Some(LoginAccess::new(
                    LoginPrompts::Unanswerable,
                    self.folders.clone(),
                )),
            }
        }
    }

    fn origin(url: &str) -> TrustedPrefix {
        TrustedPrefix::from_url(Url::parse(url).unwrap().join("/").unwrap())
    }

    fn basic(password: &str) -> String {
        basic_auth_header("u", password).expose_secret().to_owned()
    }

    /// One lookup, as an endpoint observes it.
    async fn lookup(
        credentials: &IndexCredentials,
        cache: &HttpCache,
        url: &str,
    ) -> (Result<Bytes>, Option<Refusal>) {
        let origin = origin(url);
        observed(None, credentials.fetch(cache, url, &origin, None)).await
    }

    #[tokio::test]
    async fn no_keyring_runs_before_the_workspace_is_known() {
        let machine = Machine::new();
        machine.install_keyring();
        let mut server = mockito::Server::new_async().await;
        let index = server
            .mock("GET", "/simple")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let url = format!("{}/simple", server.url());
        let credentials = machine.credentials(url.clone(), None);

        let (result, refusal) = lookup(&credentials, &HttpCache::new(), &url).await;

        assert!(result.is_err());
        assert_eq!(refusal, Some(Refusal::LoginUnavailable));
        assert_eq!(machine.calls(), 0);
        index.assert_async().await;
    }

    #[tokio::test]
    async fn a_rotated_token_costs_one_more_run() {
        let machine = Machine::new();
        machine.install_keyring();
        machine.folders.set(vec![machine.path("project")]);
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/simple")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_status(401)
            .create_async()
            .await;
        server
            .mock("GET", "/simple")
            .match_header("authorization", basic("t1").as_str())
            .with_status(401)
            .create_async()
            .await;
        server
            .mock("GET", "/simple")
            .match_header("authorization", basic("t2").as_str())
            .with_body("page")
            .create_async()
            .await;
        let url = format!("{}/simple", server.url());
        let credentials = machine.credentials(url.clone(), None);
        let cache = HttpCache::new();

        let (first, refusal) = lookup(&credentials, &cache, &url).await;
        assert!(first.is_err());
        assert_eq!(refusal, Some(Refusal::LoginRejected));
        assert_eq!(machine.calls(), 1);

        let (second, refusal) = lookup(&credentials, &cache, &url).await;
        assert_eq!(second.unwrap().as_ref(), b"page");
        assert_eq!(refusal, None);
        assert_eq!(machine.calls(), 2);

        let (third, _) = lookup(&credentials, &cache, &url).await;
        assert!(third.is_ok());
        assert_eq!(machine.calls(), 2, "the accepted login is sent at once");
    }

    #[test]
    fn a_host_bound_index_is_not_looked_up_under_a_tool_name() {
        let machine = Machine::new();
        let mut credentials = machine.credentials("https://idx.invalid/simple".into(), None);
        for (scope, named) in [(LoginScope::Any, 1), (LoginScope::HostBound, 0)] {
            credentials.sources = CredentialSources::in_home(None, scope)
                .with_keyring_service("pdm-pypi-corp".into());
            let services: Vec<String> = credentials.services().collect();

            assert_eq!(
                services[..3],
                [
                    "https://idx.invalid/simple",
                    "idx.invalid",
                    "https://idx.invalid/simple/"
                ]
            );
            assert_eq!(services.len(), 3 + named, "{scope:?}");
        }
    }

    #[tokio::test]
    async fn one_forbidden_page_leaves_a_keyring_login_to_the_others() {
        let machine = Machine::new();
        machine.install_unchanging_keyring();
        machine.folders.set(vec![machine.path("project")]);
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", mockito::Matcher::Any)
            .match_header("authorization", mockito::Matcher::Missing)
            .with_status(401)
            .create_async()
            .await;
        server
            .mock("GET", mockito::Matcher::Regex("^/simple/open".into()))
            .match_header("authorization", basic("t").as_str())
            .with_body("page")
            .create_async()
            .await;
        server
            .mock("GET", "/simple/forbidden")
            .match_header("authorization", basic("t").as_str())
            .with_status(401)
            .create_async()
            .await;
        let url = format!("{}/simple", server.url());
        let credentials = machine.credentials(url.clone(), None);
        let cache = HttpCache::new();

        for page in [
            "forbidden",
            "open1",
            "forbidden",
            "open2",
            "forbidden",
            "open3",
        ] {
            let (result, _) = lookup(&credentials, &cache, &format!("{url}/{page}")).await;
            assert_eq!(result.is_ok(), page != "forbidden", "{page}");
        }
        assert_eq!(machine.calls(), 2);
    }

    /// A forbidden page asked again after its refusal is forgotten must not cost the login,
    /// whether the program gives the same one again or a new one each time.
    #[tokio::test]
    async fn a_forbidden_page_asked_again_later_keeps_the_keyring_login() {
        for install in [
            Machine::install_unchanging_keyring,
            Machine::install_keyring,
        ] {
            let machine = Machine::new();
            install(&machine);
            machine.folders.set(vec![machine.path("project")]);
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", mockito::Matcher::Any)
                .match_header("authorization", mockito::Matcher::Missing)
                .with_status(401)
                .create_async()
                .await;
            server
                .mock("GET", "/simple/open")
                .match_header("authorization", mockito::Matcher::Regex("Basic .+".into()))
                .with_body("page")
                .create_async()
                .await;
            server
                .mock("GET", "/simple/forbidden")
                .match_header("authorization", mockito::Matcher::Regex("Basic .+".into()))
                .with_status(401)
                .create_async()
                .await;
            let url = format!("{}/simple", server.url());
            let credentials = machine.credentials(url.clone(), None);
            let cache = HttpCache::new();
            let forbidden = format!("{url}/forbidden");

            let open = format!("{url}/open");

            assert!(lookup(&credentials, &cache, &forbidden).await.0.is_err());
            for _ in 0..3 {
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(301)).await;
                tokio::time::resume();
                assert!(lookup(&credentials, &cache, &forbidden).await.0.is_err());
                let (result, refusal) = lookup(&credentials, &cache, &open).await;
                assert_eq!(result.unwrap().as_ref(), b"page");
                assert_eq!(refusal, None);
            }
            assert!(machine.calls() <= 5, "{} runs", machine.calls());
        }
    }

    /// The run made for a refused page may fail, find the keyring locked or find no entry,
    /// and the held login still reads the other pages.
    #[tokio::test]
    async fn a_recheck_that_gives_no_login_keeps_the_held_one() {
        for (failure, runs) in [
            ("exit 1", 3),
            ("exit 2", 3),
            ("echo KeyringLocked >&2; exit 1", 2),
        ] {
            let machine = Machine::new();
            machine.install_program(&format!(
                "n=0\nwhile read -r _; do n=$((n+1)); done < \"$calls\"\n[ \"$n\" -gt 1 ] && {{ {failure}; }}\nprintf '{{\"username\":\"u\",\"password\":\"t\"}}'\n",
            ));
            machine.folders.set(vec![machine.path("project")]);
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", mockito::Matcher::Any)
                .match_header("authorization", mockito::Matcher::Missing)
                .with_status(401)
                .create_async()
                .await;
            server
                .mock("GET", "/simple/open")
                .match_header("authorization", basic("t").as_str())
                .with_body("page")
                .create_async()
                .await;
            server
                .mock("GET", "/simple/forbidden")
                .match_header("authorization", basic("t").as_str())
                .with_status(401)
                .create_async()
                .await;
            let url = format!("{}/simple", server.url());
            let credentials = machine.credentials(url.clone(), None);
            let cache = HttpCache::new();

            for _ in 0..2 {
                let forbidden = format!("{url}/forbidden");
                assert!(lookup(&credentials, &cache, &forbidden).await.0.is_err());
                let (result, refusal) = lookup(&credentials, &cache, &format!("{url}/open")).await;
                assert_eq!(result.unwrap().as_ref(), b"page", "{failure}");
                assert_eq!(refusal, None, "{failure}");
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(301)).await;
                tokio::time::resume();
            }
            assert_eq!(machine.calls(), runs, "{failure}");
        }
    }

    #[tokio::test]
    async fn a_refused_url_token_is_told_apart_from_no_login() {
        let machine = Machine::new();
        machine.folders.set(vec![machine.path("project")]);
        let mut server = mockito::Server::new_async().await;
        let index = server
            .mock("GET", "/simple")
            .with_status(401)
            .expect(2)
            .create_async()
            .await;
        let url = format!("{}/simple", server.url());
        let env = MapEnv::new();
        let token = IndexLogin::of_url(&Url::parse("https://tok@idx.invalid/").unwrap())
            .unwrap()
            .unwrap();

        for (keyring, expected) in [
            (KeyringUse::Unset, Refusal::NameRefused),
            (KeyringUse::ByDefault, Refusal::NameRefusedKeyringSkipped),
        ] {
            let mut credentials = machine.credentials(url.clone(), None);
            credentials.own = Some(token.clone());
            credentials.sources =
                CredentialSources::in_home(None, LoginScope::Any).with_keyring(keyring, &env);

            let (result, refusal) = lookup(&credentials, &HttpCache::new(), &url).await;

            assert!(result.is_err());
            assert_eq!(refusal, Some(expected));
        }
        index.assert_async().await;
    }

    #[tokio::test]
    async fn a_netrc_named_inside_the_workspace_is_not_read() {
        let machine = Machine::new();
        machine.folders.set(vec![machine.path("project")]);
        let netrc = machine.path("project/netrc");
        std::fs::write(&netrc, "default login u password p\n").unwrap();
        let mut server = mockito::Server::new_async().await;
        let index = server
            .mock("GET", "/simple")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let url = format!("{}/simple", server.url());
        let credentials = machine.credentials(url.clone(), Some(&netrc));

        let (result, refusal) = lookup(&credentials, &HttpCache::new(), &url).await;

        assert!(result.is_err());
        assert_eq!(refusal, Some(Refusal::LoginUnavailable));
        index.assert_async().await;
    }

    #[tokio::test]
    async fn an_index_of_a_uv_search_is_not_asked_while_its_login_is_unknown() {
        let machine = Machine::new();
        machine.folders.set(vec![machine.path("project")]);
        let netrc = machine.path("project/netrc");
        std::fs::write(&netrc, "default login u password p\n").unwrap();
        let mut server = mockito::Server::new_async().await;
        let index = server.mock("GET", "/simple").expect(0).create_async().await;
        let url = format!("{}/simple", server.url());
        let mut credentials = machine.credentials(url.clone(), Some(&netrc));
        credentials.unreadable_netrc = UnreadableNetrc::Refuse;

        let (result, refusal) = lookup(&credentials, &HttpCache::new(), &url).await;

        assert_eq!(result.unwrap_err().http_status(), Some(401));
        assert_eq!(refusal, Some(Refusal::LoginUnavailable));
        index.assert_async().await;
    }

    #[test]
    fn netrc_of_comments_only_says_nothing() {
        assert!(sets_nothing("# nothing\n\n  # here"));
        assert!(!sets_nothing("machine\n\"unterminated"));
    }
}
