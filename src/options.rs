use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    fmt,
    sync::Arc,
    time::Duration,
};

use crate::{
    Error, ErrorKind, Location, Query, Result, algorithms,
    config::ConfigKind,
    document::Directive,
    expand::{Expansion, needs_expansion},
    parser::{self, Endpoint, Keyword, Parsed, parse_endpoint, parse_jump_host, validate_user},
    pattern,
    source::LocalUser,
};

/// A hop in a `ProxyJump` chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpHost {
    /// Login name, decoded for `ssh://` URIs and literal for other hops.
    pub user: Option<String>,
    /// Host name without brackets or URI scheme.
    pub hostname: String,
    /// Port when the hop specifies one.
    pub port: Option<u16>,
}

/// Policy for accepting host keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(ascii_case_insensitive)]
pub enum StrictHostKeyChecking {
    /// Require an existing trusted key.
    #[strum(serialize = "yes", serialize = "true")]
    Yes,
    /// Prompt before accepting a new key.
    Ask,
    /// Accept new keys automatically and reject changed keys.
    #[strum(serialize = "accept-new")]
    AcceptNew,
    /// Allow changed keys subject to client restrictions.
    #[strum(serialize = "no", serialize = "off", serialize = "false")]
    No,
}

/// An option that may require confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(ascii_case_insensitive)]
pub enum Confirmation {
    /// Enabled.
    #[strum(serialize = "yes", serialize = "true")]
    Yes,
    /// Disabled.
    #[strum(serialize = "no", serialize = "false")]
    No,
    /// Ask the user.
    Ask,
}

/// Scope of TCP keepalives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(ascii_case_insensitive)]
pub enum TcpKeepAlive {
    /// Disable keepalives.
    #[strum(serialize = "no", serialize = "false")]
    Off,
    /// Enable keepalives on the SSH transport.
    #[strum(serialize = "yes", serialize = "true", serialize = "transport")]
    Transport,
    /// Include forwarded connections.
    All,
}

/// A forwarding rule after environment and Unix socket path expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// Listening address and port or Unix socket path.
    pub listen: String,
    /// Destination endpoint, absent for dynamic SOCKS forwarding.
    pub destination: Option<String>,
}

/// Effective client settings after matching, merging and applying defaults.
/// The query expands selected paths and commands. Use [`Self::values`] for
/// the selected arguments before query expansion.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    /// Name supplied to the query.
    pub original_host: String,
    /// Target name after configuration and canonicalization.
    pub hostname: String,
    /// Remote login name.
    pub user: String,
    /// Remote TCP port.
    pub port: u16,
    /// Identity paths in order. Path expansion removes explicit `none` entries.
    pub identity_files: Vec<String>,
    /// Certificate paths in order. Path expansion removes explicit `none` entries.
    pub certificate_files: Vec<String>,
    /// Selected proxy, absent when disabled.
    pub proxy: Option<Proxy>,
    /// Authentication settings.
    pub auth: AuthenticationOptions,
    /// Connection and multiplexing settings.
    pub connection: ConnectionSettings,
    /// Host key verification settings.
    pub host_key: HostKeyOptions,
    /// Commands and environment settings.
    pub session: SessionOptions,
    /// Ordered algorithm preferences.
    pub algorithms: AlgorithmOptions,
    /// Port and agent forwarding settings.
    pub forwarding: ForwardingOptions,
    values: HashMap<&'static str, Vec<String>>,
}

impl fmt::Debug for ResolvedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedHost")
            .field("selected_settings", &self.values.len())
            .field("identity_file_count", &self.identity_files.len())
            .field("certificate_file_count", &self.certificate_files.len())
            .field("has_proxy", &self.proxy.is_some())
            .finish_non_exhaustive()
    }
}

impl ResolvedHost {
    /// Returns selected arguments by case-insensitive canonical keyword.
    /// Preserves templates before query expansion, including `User` and `SetEnv`.
    /// Includes query overrides and explicit `none`, omits implicit defaults,
    /// and preserves algorithm modifiers and rules cleared by `ClearAllForwardings`.
    /// Each forwarding rule is one string. An absent keyword yields an empty slice.
    pub fn values(&self, key: &str) -> &[String] {
        let lowered = key
            .bytes()
            .any(|b| b.is_ascii_uppercase())
            .then(|| key.to_ascii_lowercase());
        self.values
            .get(lowered.as_deref().unwrap_or(key))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

/// Proxy selected by directive precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proxy {
    /// Parsed hops in traversal order.
    Jump(Vec<JumpHost>),
    /// Proxy command, expanded when requested.
    Command(String),
}

/// Session requested by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionType {
    /// Start a shell.
    Shell,
    /// Execute a command.
    Exec,
    /// Request a subsystem.
    Subsystem,
    /// Open no session.
    None,
}

impl SessionType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Exec => "exec",
            Self::Subsystem => "subsystem",
            Self::None => "none",
        }
    }
}

/// Authentication settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationOptions {
    /// Restrict authentication to configured identities.
    pub identities_only: bool,
    /// Disable interactive prompts.
    pub batch_mode: bool,
    /// Agent selector after query expansion. Explicit `none` disables the agent.
    /// An absent selector leaves the default agent available.
    pub identity_agent: Option<String>,
    /// Allow password authentication.
    pub password_authentication: bool,
    /// Allow keyboard-interactive authentication.
    pub kbd_interactive_authentication: bool,
    /// Allow host-based authentication.
    pub hostbased_authentication: bool,
}

/// Connection and multiplexing settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSettings {
    /// Connection deadline, absent for the system timeout.
    pub connect_timeout: Option<Duration>,
    /// Number of connection attempts.
    pub connection_attempts: u32,
    /// Delay between server probes. Zero disables probes.
    pub server_alive_interval: Duration,
    /// Limit on unanswered probes.
    pub server_alive_count_max: u32,
    /// TCP keepalive scope.
    pub tcp_keep_alive: TcpKeepAlive,
    /// Multiplexing socket path after query expansion. `none` disables it.
    pub control_path: Option<String>,
    /// Expanded version suffix. Explicit `none` selects an empty suffix.
    pub version_addendum: Option<String>,
}

/// Host key verification settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyOptions {
    /// Policy for unknown or changed host keys.
    pub strict_host_key_checking: StrictHostKeyChecking,
    /// Whether to check the host IP address as well.
    pub check_host_ip: bool,
    /// Use DNS SSHFP records for verification.
    pub verify_host_key_dns: Confirmation,
    /// Policy for learning additional host keys.
    pub update_host_keys: Confirmation,
    /// Optional alias for host key lookup.
    pub host_key_alias: Option<String>,
    /// Additional command for looking up trusted host keys.
    pub known_hosts_command: Option<String>,
    /// Expanded paths of files containing revoked host keys.
    pub revoked_host_keys: Vec<String>,
    /// Whether to hash new entries in user trust databases.
    pub hash_known_hosts: bool,
    /// Expanded per-user trust database paths, empty when disabled.
    pub user_known_hosts_files: Vec<String>,
    /// System trust databases, empty when disabled.
    pub global_known_hosts_files: Vec<String>,
}

/// Commands and environment settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOptions {
    /// Kind of session requested by the client.
    pub session_type: SessionType,
    /// Tag selected by the query or the first active Tag directive.
    pub tag: Option<String>,
    /// Remote command after query expansion. `none` disables it.
    pub remote_command: Option<String>,
    /// Environment patterns remaining after removals.
    pub send_env: Vec<String>,
    /// Selected environment assignments.
    pub set_env: Vec<String>,
    /// Local command, expanded when requested and absent when disabled.
    pub local_command: Option<String>,
    /// Allow the configured local command to run.
    pub permit_local_command: bool,
}

/// Ordered algorithm preferences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmOptions {
    /// Ordered transport cipher names.
    pub ciphers: Vec<String>,
    /// Ordered message authentication algorithms.
    pub macs: Vec<String>,
    /// Ordered key exchange algorithms.
    pub kex_algorithms: Vec<String>,
    /// Ordered server host key algorithms.
    pub host_key_algorithms: Vec<String>,
    /// Ordered public key authentication algorithms.
    pub pubkey_accepted_algorithms: Vec<String>,
    /// Ordered host-based authentication algorithms.
    pub hostbased_accepted_algorithms: Vec<String>,
    /// Accepted CA signature algorithms.
    pub ca_signature_algorithms: Vec<String>,
}

/// Port and agent forwarding settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingOptions {
    /// Whether forwarding rules have been cleared.
    pub clear_all_forwardings: bool,
    /// Abort on forwarding setup failure.
    pub exit_on_forward_failure: bool,
    /// Permit other hosts to use local forwards.
    pub gateway_ports: bool,
    /// Expanded socket path for a path-valued `ForwardAgent` directive.
    /// Boolean directives leave this field absent.
    pub forward_agent_socket: Option<String>,
    /// Local and dynamic forwards in declaration order.
    pub local_forwards: Vec<Forward>,
    /// Remote forwards in declaration order.
    pub remote_forwards: Vec<Forward>,
}

/// Source of a selected configuration value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A directive in a configuration source.
    File(Location),
    /// A query override.
    CommandLine,
    /// A fallback applied after all passes.
    Default,
}

/// Origins of selected connection parameters, in resolved order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// Source of the remote port.
    pub port: Origin,
    /// Source of the remote login name.
    pub user: Origin,
    /// One source per identity file.
    pub identity_files: Vec<Origin>,
    /// One source per certificate file.
    pub certificate_files: Vec<Origin>,
}

struct Source {
    key: &'static str,
    index: usize,
    location: Location,
    chain: Vec<Location>,
}

#[derive(Default)]
pub(crate) struct Origins {
    pub(crate) chain: Vec<Location>,
    expand_paths: bool,
    sources: Vec<Source>,
}

impl Origins {
    fn record(&mut self, key: Keyword, index: usize, location: &Location) {
        self.sources.push(Source {
            key: key.as_str(),
            index,
            location: location.clone(),
            chain: self.chain.clone(),
        });
    }

    pub(crate) fn attach(&self, key: &str, index: usize, mut error: Error) -> Error {
        if let Some(source) = self
            .sources
            .iter()
            .find(|source| source.key == key && source.index == index)
        {
            error.include_chain = source.chain.clone();
            error = error.at(&source.location);
        }
        error
    }
}

type Endpoints<T> = (Option<Endpoint<T>>, Option<Endpoint<T>>);

#[derive(Default)]
struct Forwards {
    rules: Vec<Forward>,
    seen: HashSet<Endpoints<Box<str>>>,
}

impl Forwards {
    fn is_new(&mut self, endpoints: Endpoints<&str>) -> bool {
        const SCAN_LIMIT: usize = 16;
        if self.rules.len() <= SCAN_LIMIT {
            return !self.rules.iter().any(|rule| {
                parse_endpoint(&rule.listen) == endpoints.0
                    && rule.destination.as_deref().and_then(parse_endpoint) == endpoints.1
            });
        }
        let owned = |(listen, destination): Endpoints<&str>| {
            (
                listen.map(Endpoint::into_owned),
                destination.map(Endpoint::into_owned),
            )
        };
        if self.seen.is_empty() {
            self.seen.extend(self.rules.iter().map(|rule| {
                owned((
                    parse_endpoint(&rule.listen),
                    rule.destination.as_deref().and_then(parse_endpoint),
                ))
            }));
        }
        self.seen.insert(owned(endpoints))
    }
}

#[derive(Default)]
pub(crate) struct Options {
    pub(crate) origins: Origins,
    port: Option<u16>,
    strict_host_key_checking: Option<StrictHostKeyChecking>,
    verify_host_key_dns: Option<Confirmation>,
    update_host_keys: Option<Confirmation>,
    tcp_keep_alive: Option<TcpKeepAlive>,
    connect_timeout: Option<Duration>,
    server_alive_interval: Option<Duration>,
    algorithms: Vec<(Keyword, algorithms::AlgorithmList)>,
    values: HashMap<&'static str, Vec<String>>,
    trace: Option<Trace>,
    jump_hosts: Vec<JumpHost>,
    identities: Vec<ConfigKind>,
    certificates: Vec<ConfigKind>,
    local: Forwards,
    remote: Forwards,
}

impl Options {
    pub(crate) fn new(query: &Query<'_>, trace: bool) -> Result<Self> {
        if let Some(user) = query.user {
            validate_user(user)?;
        }
        if query.port == Some(0) {
            return Err(Error::new(ErrorKind::InvalidPort, "port must be positive"));
        }
        let mut options = Self {
            origins: Origins {
                expand_paths: query.expand_paths,
                ..Origins::default()
            },
            port: query.port,
            trace: trace.then(|| Trace {
                port: if query.port.is_some() {
                    Origin::CommandLine
                } else {
                    Origin::Default
                },
                user: if query.user.is_some() {
                    Origin::CommandLine
                } else {
                    Origin::Default
                },
                identity_files: Vec::new(),
                certificate_files: Vec::new(),
            }),
            ..Self::default()
        };
        if let Some(user) = query.user {
            options
                .values
                .insert(Keyword::User.as_str(), vec![user.into()]);
        }
        if let Some(port) = query.port {
            options
                .values
                .insert(Keyword::Port.as_str(), vec![port.to_string()]);
        }
        for path in &query.identities {
            let path = path.to_str().ok_or_else(|| {
                Error::new(ErrorKind::InvalidValue, "identity path must be UTF-8")
            })?;
            if path.is_empty() {
                return Err(Error::new(ErrorKind::InvalidValue, "empty IdentityFile"));
            }
            options.add_file(Keyword::IdentityFile, path, ConfigKind::User, None)?;
        }
        if let Some(chain) = query.jump {
            options.select_jump(chain, true, None)?;
        }
        if let Some(tag) = query.tag.filter(|tag| !tag.is_empty()) {
            options
                .values
                .insert(Keyword::Tag.as_str(), vec![tag.into()]);
        }
        if let Some(kind) = query.session {
            let value = match kind {
                SessionType::None | SessionType::Subsystem => kind.as_str(),
                SessionType::Shell | SessionType::Exec => "default",
            };
            options
                .values
                .insert(Keyword::SessionType.as_str(), vec![value.into()]);
        }
        Ok(options)
    }

    pub(crate) fn jump_host(&self) -> &str {
        self.jump_hosts
            .last()
            .map(|hop| hop.hostname.as_str())
            .unwrap_or_default()
    }

    pub(crate) fn get(&self, key: Keyword) -> Option<&str> {
        self.all(key).first().map(String::as_str)
    }

    pub(crate) fn all(&self, key: Keyword) -> &[String] {
        self.values
            .get(key.as_str())
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub(crate) fn apply(
        &mut self,
        d: &Directive,
        active: bool,
        kind: ConfigKind,
        local: &LocalUser<'_>,
    ) -> Result<()> {
        fn select<T>(slot: &mut Option<T>, value: Option<T>, active: bool) -> bool {
            if active && slot.is_none() {
                *slot = value;
                return true;
            }
            false
        }

        let key = d.kind;
        match key {
            Keyword::LocalForward | Keyword::DynamicForward | Keyword::RemoteForward => {
                return self.add_forward(d, active, local);
            }
            Keyword::ProxyJump => {
                let raw = d.args[0].as_str();
                let chain = raw
                    .split_once('#')
                    .map_or(raw, |(value, _)| value)
                    .trim_end();
                return self.select_jump(chain, active, Some(&d.location));
            }
            _ => {}
        }
        let selected = match d.parsed {
            Parsed::Invalid => {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!("invalid {} argument: {}", key.as_str(), d.args.join(" ")),
                ));
            }
            Parsed::Algorithms(ref cache) => {
                let Some(list) = cache.get_or_init(|| algorithms::parse(key, &d.args[0])) else {
                    return Err(Error::new(
                        ErrorKind::InvalidValue,
                        format!("invalid {} list: {}", key.as_str(), d.args[0]),
                    ));
                };
                if active && let Entry::Vacant(entry) = self.values.entry(key.as_str()) {
                    entry.insert(d.args.clone());
                    self.algorithms.push((key, Arc::clone(list)));
                }
                return Ok(());
            }
            Parsed::Port(port) => {
                if select(&mut self.port, Some(port), active) {
                    self.values.insert(key.as_str(), vec![port.to_string()]);
                    if let Some(trace) = &mut self.trace {
                        trace.port = Origin::File(d.location.clone());
                    }
                }
                return Ok(());
            }
            Parsed::VerifyHostKeyDns(value) => {
                select(&mut self.verify_host_key_dns, Some(value), active)
            }
            Parsed::UpdateHostKeys(value) => {
                select(&mut self.update_host_keys, Some(value), active)
            }
            Parsed::StrictHostKeyChecking(value) => {
                select(&mut self.strict_host_key_checking, Some(value), active)
            }
            Parsed::TcpKeepAlive(value) => select(&mut self.tcp_keep_alive, Some(value), active),
            Parsed::ConnectTimeout(value) => select(&mut self.connect_timeout, value, active),
            Parsed::ServerAliveInterval(value) => {
                select(&mut self.server_alive_interval, value, active)
            }
            Parsed::Other | Parsed::Match(_) => {
                match parser::validate_args(key, &d.args) {
                    Err(error) if !active && error.kind == ErrorKind::Unsupported => return Ok(()),
                    result => result?,
                }
                if active && key == Keyword::RefuseConnection {
                    return Err(Error::new(ErrorKind::Refused, d.args[0].as_str()));
                }
                active
            }
        };
        if !selected {
            return Ok(());
        }
        match key {
            Keyword::IdentityFile | Keyword::CertificateFile => {
                self.add_file(key, &d.args[0], kind, Some(&d.location))
            }
            Keyword::SendEnv => {
                self.update_send_env(&d.args);
                Ok(())
            }
            Keyword::ProxyCommand if !self.jump_hosts.is_empty() => Ok(()),
            Keyword::ConnectTimeout | Keyword::ServerAliveInterval => {
                self.values.insert(key.as_str(), d.args.clone());
                Ok(())
            }
            _ => self.select_value(d),
        }
    }

    pub(crate) fn finish(
        mut self,
        original_host: &str,
        hostname: String,
        local: &LocalUser<'_>,
    ) -> Result<(ResolvedHost, Option<Trace>, Origins)> {
        let mut identity_files = self.all(Keyword::IdentityFile).to_vec();
        if identity_files.is_empty() {
            identity_files = [
                "rsa",
                "ecdsa",
                "ecdsa_sk",
                "ed25519",
                "ed25519_sk",
                "mldsa44_ed25519",
            ]
            .map(|name| format!("~/.ssh/id_{name}"))
            .into();
            if let Some(trace) = &mut self.trace {
                trace
                    .identity_files
                    .resize(identity_files.len(), Origin::Default);
            }
        }
        let flag = |key| self.get(key).is_some_and(parser::is_yes);
        let enabled = |key| {
            self.get(key)
                .filter(|s| !s.eq_ignore_ascii_case("none"))
                .map(str::to_owned)
        };
        let number = |key, default| {
            self.get(key)
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(default)
        };
        let files = |key, base: &str| match self.all(key) {
            [] => vec![base.to_owned(), format!("{base}2")],
            [one] if one.eq_ignore_ascii_case("none") => Vec::new(),
            values => values.to_vec(),
        };
        let verify_host_key_dns = self.verify_host_key_dns.unwrap_or(Confirmation::No);
        let user_files = self.all(Keyword::UserKnownHostsFile);
        let update_default = if verify_host_key_dns == Confirmation::No
            && (user_files.is_empty() || user_files == ["~/.ssh/known_hosts"])
        {
            Confirmation::Yes
        } else {
            Confirmation::No
        };
        let clear_all_forwardings = flag(Keyword::ClearAllForwardings);
        let proxy_command = enabled(Keyword::ProxyCommand);
        let host = ResolvedHost {
            original_host: original_host.to_owned(),
            hostname,
            user: self
                .get(Keyword::User)
                .or_else(|| local.username())
                .unwrap_or_default()
                .to_owned(),
            port: self.port.unwrap_or(22),
            identity_files,
            certificate_files: self.all(Keyword::CertificateFile).to_vec(),
            auth: AuthenticationOptions {
                identities_only: flag(Keyword::IdentitiesOnly),
                batch_mode: flag(Keyword::BatchMode),
                identity_agent: self.get(Keyword::IdentityAgent).map(str::to_owned),
                password_authentication: self
                    .get(Keyword::PasswordAuthentication)
                    .is_none_or(parser::is_yes),
                kbd_interactive_authentication: self
                    .get(Keyword::KbdInteractiveAuthentication)
                    .is_none_or(parser::is_yes),
                hostbased_authentication: flag(Keyword::HostbasedAuthentication),
            },
            connection: ConnectionSettings {
                connect_timeout: self.connect_timeout,
                connection_attempts: number(Keyword::ConnectionAttempts, 1),
                server_alive_interval: self.server_alive_interval.unwrap_or_default(),
                server_alive_count_max: number(Keyword::ServerAliveCountMax, 3),
                tcp_keep_alive: self.tcp_keep_alive.unwrap_or(TcpKeepAlive::Transport),
                control_path: enabled(Keyword::ControlPath),
                version_addendum: self.get(Keyword::VersionAddendum).map(|s| {
                    if s.eq_ignore_ascii_case("none") {
                        String::new()
                    } else {
                        s.to_owned()
                    }
                }),
            },
            host_key: HostKeyOptions {
                strict_host_key_checking: self
                    .strict_host_key_checking
                    .unwrap_or(StrictHostKeyChecking::Ask),
                check_host_ip: flag(Keyword::CheckHostIp),
                verify_host_key_dns,
                update_host_keys: self.update_host_keys.unwrap_or(update_default),
                host_key_alias: self.get(Keyword::HostKeyAlias).map(str::to_owned),
                known_hosts_command: enabled(Keyword::KnownHostsCommand),
                revoked_host_keys: match self.all(Keyword::RevokedHostKeys) {
                    [one] if one.eq_ignore_ascii_case("none") => Vec::new(),
                    paths => paths.to_vec(),
                },
                hash_known_hosts: flag(Keyword::HashKnownHosts),
                user_known_hosts_files: files(Keyword::UserKnownHostsFile, "~/.ssh/known_hosts"),
                global_known_hosts_files: files(
                    Keyword::GlobalKnownHostsFile,
                    "/etc/ssh/ssh_known_hosts",
                ),
            },
            session: SessionOptions {
                session_type: match self.get(Keyword::SessionType) {
                    Some("none") => SessionType::None,
                    Some("subsystem") => SessionType::Subsystem,
                    _ => SessionType::Shell,
                },
                tag: self.get(Keyword::Tag).map(str::to_owned),
                remote_command: enabled(Keyword::RemoteCommand),
                send_env: self.all(Keyword::SendEnv).to_vec(),
                set_env: self.all(Keyword::SetEnv).to_vec(),
                local_command: enabled(Keyword::LocalCommand),
                permit_local_command: flag(Keyword::PermitLocalCommand),
            },
            algorithms: algorithms::finish(&self.algorithms),
            forwarding: ForwardingOptions {
                clear_all_forwardings,
                exit_on_forward_failure: flag(Keyword::ExitOnForwardFailure),
                gateway_ports: flag(Keyword::GatewayPorts),
                forward_agent_socket: self
                    .get(Keyword::ForwardAgent)
                    .filter(|v| !parser::is_flag(v))
                    .map(str::to_owned),
                local_forwards: if clear_all_forwardings {
                    Vec::new()
                } else {
                    self.local.rules
                },
                remote_forwards: if clear_all_forwardings {
                    Vec::new()
                } else {
                    self.remote.rules
                },
            },

            proxy: if self.jump_hosts.is_empty() {
                proxy_command.map(Proxy::Command)
            } else {
                Some(Proxy::Jump(self.jump_hosts))
            },
            values: self.values,
        };
        if let Some(Proxy::Jump(hops)) = &host.proxy {
            check_jump_loop(hops, &host.hostname, host.port, &host.user)
                .map_err(|e| self.origins.attach(Keyword::ProxyJump.as_str(), 0, e))?;
        }
        Ok((host, self.trace, self.origins))
    }
}

impl Options {
    fn add_file(
        &mut self,
        key: Keyword,
        first: &str,
        kind: ConfigKind,
        location: Option<&Location>,
    ) -> Result<()> {
        let identity = key == Keyword::IdentityFile;
        let kinds = if identity {
            &mut self.identities
        } else {
            &mut self.certificates
        };
        let files = self.values.entry(key.as_str()).or_default();
        if files.len() >= 100 {
            return Err(Error::new(
                ErrorKind::InvalidValue,
                format!("too many {} entries", key.as_str()),
            ));
        }
        if files
            .iter()
            .zip(kinds.iter())
            .any(|(file, previous)| file == first && *previous == kind)
        {
            return Ok(());
        }
        if let Some(location) = location
            && self.origins.expand_paths
            && needs_expansion(first)
        {
            self.origins.record(key, files.len(), location);
        }
        kinds.push(kind);
        files.push(first.to_owned());
        if let Some(trace) = &mut self.trace {
            let origins = if identity {
                &mut trace.identity_files
            } else {
                &mut trace.certificate_files
            };
            origins.push(
                location
                    .cloned()
                    .map(Origin::File)
                    .unwrap_or(Origin::CommandLine),
            );
        }
        Ok(())
    }

    fn update_send_env(&mut self, args: &[String]) {
        let env = self.values.entry(Keyword::SendEnv.as_str()).or_default();
        for name in args {
            if let Some(remove) = name.strip_prefix('-') {
                env.retain(|old| !pattern::wildcard(remove, old));
            } else {
                env.push(name.clone());
            }
        }
    }

    fn select_value(&mut self, d: &Directive) -> Result<()> {
        let key = d.kind;
        let args = &d.args;
        let first = &args[0];
        if let Some(previous) = self.values.get_mut(key.as_str()) {
            if key == Keyword::ForwardX11Timeout && previous.first().is_some_and(|s| s == "none") {
                previous.clone_from(args);
            } else if key == Keyword::RekeyLimit
                && previous.get(1).is_none_or(|s| s == "none")
                && let Some(interval) = args.get(1).filter(|s| *s != "none")
            {
                previous.truncate(1);
                previous.push(interval.clone());
            }
            return Ok(());
        }
        let mut args = args.clone();
        match key {
            Keyword::HostName => Expansion::HostName.validate_tokens(first)?,
            Keyword::CanonicalizeHostname | Keyword::CanonicalizeFallbackLocal => {
                args[0] = match first.to_ascii_lowercase().as_str() {
                    "true" | "yes" => "yes",
                    "always" => "always",
                    _ => "no",
                }
                .to_owned();
            }
            Keyword::CanonicalDomains
            | Keyword::CanonicalizePermittedCnames
            | Keyword::SessionType => {
                for arg in &mut args {
                    arg.make_ascii_lowercase();
                    if key == Keyword::CanonicalDomains && arg.ends_with('.') {
                        arg.pop();
                    }
                }
            }
            Keyword::VersionAddendum => {
                if let Some((value, _)) = first.split_once('#') {
                    args[0] = value.trim_end().to_owned();
                }
            }
            Keyword::SetEnv => {
                let mut names = HashSet::new();
                args.retain(|s| names.insert(s.split('=').next().unwrap_or_default().to_owned()));
            }
            Keyword::LogVerbose => args.truncate(1),
            _ => (),
        }

        let deferred = match key {
            Keyword::CanonicalizeHostname
            | Keyword::CanonicalizePermittedCnames
            | Keyword::RemoteCommand => true,
            Keyword::ProxyCommand | Keyword::KnownHostsCommand | Keyword::LocalCommand => {
                self.origins.expand_paths
            }
            Keyword::User
            | Keyword::SetEnv
            | Keyword::ControlPath
            | Keyword::IdentityAgent
            | Keyword::RevokedHostKeys
            | Keyword::ForwardAgent
            | Keyword::VersionAddendum
            | Keyword::UserKnownHostsFile => args.iter().any(|arg| needs_expansion(arg)),
            _ => false,
        };
        if deferred {
            self.origins.record(key, 0, &d.location);
        }
        self.values.insert(key.as_str(), args);
        if key == Keyword::User
            && let Some(trace) = &mut self.trace
        {
            trace.user = Origin::File(d.location.clone());
        }
        Ok(())
    }

    fn add_forward(&mut self, d: &Directive, active: bool, local: &LocalUser<'_>) -> Result<()> {
        let expanded;
        let args = if d.args.iter().any(|arg| arg.contains("${")) {
            expanded = d
                .args
                .iter()
                .map(|arg| local.expand_environment(arg))
                .collect::<Result<Vec<_>>>()?;
            &expanded
        } else {
            &d.args
        };
        let remote = d.kind == Keyword::RemoteForward;
        let (key, forwards) = if remote {
            (Keyword::RemoteForward, &mut self.remote)
        } else {
            (Keyword::LocalForward, &mut self.local)
        };
        if active
            && forwards.rules.last().is_some_and(|rule| {
                rule.listen == args[0] && rule.destination.as_ref() == args.get(1)
            })
        {
            return Ok(());
        }
        let listen = parse_endpoint(&args[0]);
        let destination = args.get(1).and_then(|arg| parse_endpoint(arg));
        let valid_destination = match destination {
            Some(Endpoint::Socket(_) | Endpoint::Tcp(Some(_), 1..)) => true,
            None => args.len() == 1 && d.kind != Keyword::LocalForward,
            _ => false,
        };
        if !valid_destination
            || listen.is_none()
            || (!remote && matches!(listen, Some(Endpoint::Tcp(_, 0))))
        {
            return Err(Error::new(
                ErrorKind::InvalidValue,
                format!("invalid {} argument: {}", d.kind.as_str(), args.join(" ")),
            ));
        }
        if !active || !forwards.is_new((listen, destination)) {
            return Ok(());
        }
        if [listen, destination]
            .iter()
            .any(|endpoint| matches!(endpoint, Some(Endpoint::Socket(path)) if path.contains('%')))
        {
            self.origins.record(key, forwards.rules.len(), &d.location);
        }
        forwards.rules.push(Forward {
            listen: args[0].clone(),
            destination: args.get(1).cloned(),
        });
        self.values
            .entry(d.kind.as_str())
            .or_default()
            .push(args.join(" "));
        Ok(())
    }

    fn select_jump(
        &mut self,
        chain: &str,
        active: bool,
        location: Option<&Location>,
    ) -> Result<()> {
        let none = chain.eq_ignore_ascii_case("none");
        let selected = active
            && self.get(Keyword::ProxyJump).is_none()
            && (none || self.get(Keyword::ProxyCommand).is_none());
        let mut hops = Vec::new();
        if !none {
            for value in chain.split(',') {
                let hop = parse_jump_host(value).ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidValue,
                        format!("invalid ProxyJump hop: {value}"),
                    )
                })?;
                if selected {
                    hops.push(hop);
                }
            }
        }
        if selected {
            self.values
                .insert(Keyword::ProxyJump.as_str(), vec![chain.to_owned()]);
            self.jump_hosts = hops;
            if let Some(location) = location {
                self.origins.record(Keyword::ProxyJump, 0, location);
            }
        }
        Ok(())
    }
}

pub(crate) fn check_jump_loop(
    hops: &[JumpHost],
    hostname: &str,
    port: u16,
    user: &str,
) -> Result<()> {
    if let Some(jump) = hops.last()
        && jump.hostname == hostname
        && jump.port.unwrap_or(22) == port
        && jump.user.as_deref().is_none_or(|login| login == user)
    {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            format!("jumphost loop via {}", jump.hostname),
        ));
    }
    Ok(())
}
