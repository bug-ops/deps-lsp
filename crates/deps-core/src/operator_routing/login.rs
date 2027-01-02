//! The login an operator's index is read with, and the places it is looked for (#2666).
//!
//! In order: the index URL's userinfo, the reading tool's own settings, netrc, the `keyring`
//! program. Every value comes from the environment or an operator-owned file, so a repository
//! can neither name a login nor have one sent to an index of its own.

use std::collections::BTreeSet;
use std::path::PathBuf;

use url::Url;

use super::keyring::KeyringEnvironment;
use crate::config_trust::{OperatorEnvName, OperatorEnvValue, OperatorPath};
use crate::net_policy::EnvSource;
use crate::secret::{AuthorizationValue, Redacted, basic_auth_header};

/// A user name, or a user name and password, for one index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexLogin {
    user: Redacted,
    password: Option<Redacted>,
}

impl IndexLogin {
    pub(crate) const fn new(user: Redacted, password: Option<Redacted>) -> Self {
        Self { user, password }
    }

    /// The login in the userinfo of `url`, percent-decoded; `Ok(None)` without userinfo.
    ///
    /// # Errors
    ///
    /// [`UndecodableUserinfo`] when the decoded userinfo is not UTF-8.
    pub(crate) fn of_url(url: &Url) -> Result<Option<Self>, UndecodableUserinfo> {
        if url.username().is_empty() && url.password().is_none() {
            return Ok(None);
        }
        let decode = |text: &str| {
            urlencoding::decode(text)
                .map(|decoded| Redacted::new(decoded.into_owned()))
                .map_err(|_| UndecodableUserinfo)
        };
        let user = decode(url.username())?;
        let password = url.password().map(decode).transpose()?;
        Ok(Some(Self::new(user, password)))
    }

    pub(crate) fn user(&self) -> &str {
        self.user.expose_secret()
    }

    pub(crate) const fn has_password(&self) -> bool {
        self.password.is_some()
    }

    pub(crate) fn header(&self) -> AuthorizationValue {
        let password = self.password.as_ref().map_or("", Redacted::expose_secret);
        basic_auth_header(self.user(), password)
    }

    /// Every part, for a digest only.
    pub(crate) fn digest_input(&self) -> Redacted {
        let password = self.password.as_ref().map_or("", Redacted::expose_secret);
        Redacted::new(format!(
            "{}\0{}\0{password}",
            self.user(),
            self.has_password()
        ))
    }
}

/// The userinfo of a URL does not decode to text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UndecodableUserinfo;

/// The login a tool's own setting gives an index, such as `PDM_PYPI_USERNAME`.
///
/// Built only from the environment or an operator-owned file. `Debug` shows no value.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::OperatorEnvName;
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::ToolLogin;
///
/// let env = MapEnv::new().with_var("PDM_PYPI_USERNAME", "ci");
/// let user = OperatorEnvName::fixed("PDM_PYPI_USERNAME");
/// let password = OperatorEnvName::fixed("PDM_PYPI_PASSWORD");
///
/// let login = ToolLogin::from_env(&env, &user, &password).unwrap();
/// assert!(!format!("{login:?}").contains("ci"));
/// assert!(ToolLogin::from_env(&MapEnv::new(), &user, &password).is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolLogin {
    user: Option<Redacted>,
    password: Option<Redacted>,
}

/// How a tool's settings complete a URL whose login is a user name alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum UrlUserRule {
    /// uv: settings of the same user name supply the password.
    #[default]
    SameUser,
    /// PDM: settings with a user name and a password replace the URL's, and a password alone
    /// completes it once netrc and `keyring` have not.
    PdmSettings,
}

impl ToolLogin {
    /// The login the variables `user` and `password` of `env` give, `None` when both are unset
    /// or empty.
    #[must_use]
    pub fn from_env(
        env: &(impl EnvSource + ?Sized),
        user: &OperatorEnvName,
        password: &OperatorEnvName,
    ) -> Option<Self> {
        let read = |name| {
            OperatorEnvValue::read(env, name)
                .filter(|value| !value.is_empty())
                .map(|value| Redacted::new(value.as_str().to_owned()))
        };
        Self::of(read(user), read(password))
    }

    /// The login `username` and `password` of the operator-owned `file`, `None` when both are
    /// absent or empty.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::{MachineFile, OperatorPath, SystemRoot};
    /// use deps_core::operator_routing::ToolLogin;
    ///
    /// let file = OperatorPath::machine(&SystemRoot::host(), MachineFile::UvToml);
    /// assert!(ToolLogin::from_file(&file, Some("ci"), None).is_some());
    /// assert!(ToolLogin::from_file(&file, None, None).is_none());
    /// ```
    #[must_use]
    pub fn from_file(
        _file: &OperatorPath,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Option<Self> {
        let read = |value: Option<&str>| {
            value
                .filter(|value| !value.is_empty())
                .map(|value| Redacted::new(value.to_owned()))
        };
        Self::of(read(username), read(password))
    }

    fn of(user: Option<Redacted>, password: Option<Redacted>) -> Option<Self> {
        (user.is_some() || password.is_some()).then_some(Self { user, password })
    }

    /// These settings, with what they leave unset taken from `later`.
    pub(super) fn or(self, later: Self) -> Self {
        Self {
            user: self.user.or(later.user),
            password: self.password.or(later.password),
        }
    }

    /// The login of these settings alone; an unset user name is empty.
    pub(super) fn login(&self) -> IndexLogin {
        let user = self.user.clone();
        IndexLogin::new(
            user.unwrap_or_else(|| Redacted::new(String::new())),
            self.password.clone(),
        )
    }

    /// The login that takes the place of `url`, a user name alone, before any other source is
    /// asked.
    pub(super) fn replacing(&self, url: &IndexLogin, rule: UrlUserRule) -> Option<IndexLogin> {
        let (user, _) = (self.user.as_ref()?, self.password.as_ref()?);
        let applies = match rule {
            UrlUserRule::SameUser => user.expose_secret() == url.user(),
            UrlUserRule::PdmSettings => true,
        };
        applies.then(|| self.login())
    }

    /// The login that completes `url`, a user name alone, once netrc and `keyring` have not.
    pub(super) fn completing_last(
        &self,
        url: &IndexLogin,
        rule: UrlUserRule,
    ) -> Option<IndexLogin> {
        match rule {
            UrlUserRule::PdmSettings if self.user.is_none() => self
                .password
                .clone()
                .map(|password| IndexLogin::new(url.user.clone(), Some(password))),
            UrlUserRule::PdmSettings | UrlUserRule::SameUser => None,
        }
    }
}

/// uv's `authenticate` setting of an index.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthenticatePolicy {
    /// A login is sent when one is found.
    #[default]
    Auto,
    /// Without a login nothing is requested.
    Always,
    /// No login is looked for or sent.
    Never,
}

/// Whether and when the `keyring` program is asked for an index, from the tools that read it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyringUse {
    /// No tool that reads the index uses it.
    #[default]
    Unset,
    /// The operator turned it off.
    Disabled,
    /// pip and PDM use it by their own default: after a refusal, and only where a prompt can be
    /// answered.
    ByDefault,
    /// uv turned on: before a request, for a user name without a password.
    BeforeRequest,
    /// pip turned on: after a refusal.
    AfterRefusal,
}

impl KeyringUse {
    /// What two tools naming one index amount to: off wins, then the later moment of asking,
    /// which sends a lone token to the index before it becomes a process argument.
    const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Disabled, _) | (_, Self::Disabled) => Self::Disabled,
            (Self::AfterRefusal, _)
            | (_, Self::AfterRefusal)
            | (Self::BeforeRequest, Self::ByDefault)
            | (Self::ByDefault, Self::BeforeRequest) => Self::AfterRefusal,
            (Self::BeforeRequest, _) | (_, Self::BeforeRequest) => Self::BeforeRequest,
            (Self::ByDefault, _) | (_, Self::ByDefault) => Self::ByDefault,
            (Self::Unset, Self::Unset) => Self::Unset,
        }
    }
}

/// Which of the logins kept outside an index's own declaration it may be sent.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::LoginScope;
///
/// assert!(LoginScope::HostBound < LoginScope::Any);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoginScope {
    /// Only what is kept for the index's own host, for one named by a file that may be a
    /// project's: no netrc `default` entry and no `keyring` entry under a tool's own name.
    #[default]
    HostBound,
    /// Any of them, for an index the operator named.
    Any,
}

/// Where the login of an index may be looked for, besides its URL and its tool's settings.
///
/// Reads nothing when built; only an [`OperatorRoutes`](super::OperatorRoutes) with full index
/// access looks there.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::{
///     AuthenticatePolicy, CredentialSources, KeyringUse, LoginScope,
/// };
///
/// let env = MapEnv::new();
/// let sources = CredentialSources::in_home(None, LoginScope::Any)
///     .with_netrc(&env)
///     .with_keyring(KeyringUse::ByDefault, &env)
///     .with_authenticate(AuthenticatePolicy::Auto);
/// assert_ne!(sources, CredentialSources::default());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialSources {
    pub(crate) netrc: Option<NetrcSource>,
    pub(crate) keyring: KeyringUse,
    pub(crate) authenticate: AuthenticatePolicy,
    pub(crate) scope: LoginScope,
    pub(crate) environment: Option<KeyringEnvironment>,
    pub(crate) services: BTreeSet<String>,
    pub(crate) home: Option<OperatorPath>,
}

/// The netrc file to read, and what named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetrcSource {
    /// `NETRC`, refused when it lies in a workspace.
    Variable(PathBuf),
    /// The file in the home directory.
    Home(PathBuf),
}

impl CredentialSources {
    /// No source yet. `home` holds the user's netrc file and is where `keyring` runs; `scope`
    /// says which of the logins found there the index may be sent.
    #[must_use]
    pub fn in_home(home: Option<&OperatorPath>, scope: LoginScope) -> Self {
        Self {
            home: home.cloned(),
            scope,
            ..Self::default()
        }
    }

    /// Reads `NETRC` when it is an absolute path, else the netrc file of the home directory.
    #[must_use]
    pub fn with_netrc(mut self, env: &(impl EnvSource + ?Sized)) -> Self {
        let named = env
            .var_os("NETRC")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute());
        let file = if cfg!(windows) { "_netrc" } else { ".netrc" };
        self.netrc = named.map(NetrcSource::Variable).or_else(|| {
            let home = self.home.as_ref()?;
            Some(NetrcSource::Home(home.join(file).as_path().to_path_buf()))
        });
        self
    }

    /// Asks the `keyring` program as `usage` says, with the parts of `env` it may see.
    #[must_use]
    pub fn with_keyring(mut self, usage: KeyringUse, env: &(impl EnvSource + ?Sized)) -> Self {
        self.keyring = usage;
        self.environment = match usage {
            KeyringUse::Unset | KeyringUse::Disabled => None,
            KeyringUse::ByDefault | KeyringUse::BeforeRequest | KeyringUse::AfterRefusal => {
                Some(KeyringEnvironment::capture(env))
            }
        };
        self
    }

    /// uv's `authenticate` setting of the index.
    #[must_use]
    pub const fn with_authenticate(mut self, policy: AuthenticatePolicy) -> Self {
        self.authenticate = policy;
        self
    }

    /// A further name `keyring` may hold the login under, asked after the URL and the host.
    #[must_use]
    pub fn with_keyring_service(mut self, service: String) -> Self {
        self.services.insert(service);
        self
    }

    /// Adds what another tool naming the same index allows; the stricter setting wins, but an
    /// index one of them names as the operator's has that scope.
    pub(crate) fn combine(&mut self, other: &Self) {
        if self.home.is_none() {
            self.home.clone_from(&other.home);
        }
        if self.netrc.is_none() {
            self.netrc.clone_from(&other.netrc);
        }
        self.keyring = self.keyring.combine(other.keyring);
        self.authenticate = self.authenticate.max(other.authenticate);
        self.scope = self.scope.max(other.scope);
        if self.environment.is_none() {
            self.environment.clone_from(&other.environment);
        }
        if self.keyring == KeyringUse::Disabled {
            self.environment = None;
        }
        self.services.extend(other.services.iter().cloned());
    }

    /// What tells two sets apart, naming no secret.
    pub(crate) fn fingerprint(&self) -> String {
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}",
            self.netrc, self.keyring, self.authenticate, self.scope, self.services
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_is_decoded_and_a_lone_user_has_no_password() {
        let login = |url: &str| IndexLogin::of_url(&Url::parse(url).unwrap());
        let both = login("https://u%40x:p%3Aw@h.example/").unwrap().unwrap();
        assert_eq!(both.header().expose_secret(), "Basic dUB4OnA6dw==");
        let lone = login("https://T0KEN-lone@h.example/").unwrap().unwrap();
        assert!(!lone.has_password());
        assert_eq!(lone.header().expose_secret(), "Basic VDBLRU4tbG9uZTo=");
        assert_eq!(login("https://h.example/").unwrap(), None);
        assert_eq!(login("https://%ff@h.example/"), Err(UndecodableUserinfo));
    }

    #[test]
    fn a_login_never_shows_its_parts() {
        let login = IndexLogin::of_url(&Url::parse("https://anna:s3cr3t@h.example/").unwrap())
            .unwrap()
            .unwrap();
        let shown = format!("{login:?}");
        assert!(
            !shown.contains("s3cr3t") && !shown.contains("anna"),
            "{shown}"
        );
    }

    #[test]
    fn the_stricter_setting_of_two_tools_wins() {
        use KeyringUse::{AfterRefusal, BeforeRequest, ByDefault, Disabled, Unset};
        for (left, right, expected) in [
            (Disabled, AfterRefusal, Disabled),
            (Unset, Disabled, Disabled),
            (BeforeRequest, ByDefault, AfterRefusal),
            (BeforeRequest, Unset, BeforeRequest),
            (ByDefault, Unset, ByDefault),
            (Unset, Unset, Unset),
        ] {
            assert_eq!(left.combine(right), expected, "{left:?} {right:?}");
            assert_eq!(right.combine(left), expected, "{right:?} {left:?}");
        }
        assert!(AuthenticatePolicy::Never > AuthenticatePolicy::Always);
        assert!(AuthenticatePolicy::Always > AuthenticatePolicy::Auto);
    }
}
