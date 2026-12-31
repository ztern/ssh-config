use crate::{
    Error, ErrorKind, Proxy, ResolvedHost, Result,
    options::{Options, Origins, Trace},
    parser::{Keyword, validate_user},
    source::LocalUser,
};
use sha1::{Digest, Sha1};
use std::{borrow::Cow, fmt::Write};

/// Directive whose expansion rules apply to a raw value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, strum::AsRefStr)]
#[strum(serialize_all = "lowercase")]
pub(crate) enum Expansion {
    /// Remote hostname template.
    HostName,
    /// Configured remote username, before the remote user and hash are available.
    User,
    /// Value after the first equals sign in a SetEnv assignment.
    SetEnv,
    /// Forwarded agent socket path.
    ForwardAgent,
    /// Identity path.
    IdentityFile,
    /// Certificate path.
    CertificateFile,
    /// Multiplexing socket path.
    ControlPath,
    /// Agent socket path.
    IdentityAgent,
    /// Include path, leaving tilde handling to the file loader.
    Include,
    /// Known hosts lookup command.
    KnownHostsCommand,
    /// Local command.
    LocalCommand,
    /// Remote command.
    RemoteCommand,
    ForwardSocket,
    /// Match predicate command.
    MatchExec,
    /// Proxy command.
    ProxyCommand,
    /// Jump specification.
    ProxyJump,
    /// Revocation file.
    RevokedHostKeys,
    /// User known hosts path.
    UserKnownHostsFile,
    /// Client version suffix.
    VersionAddendum,
}

#[derive(PartialEq, Eq)]
enum Substitution {
    Tokens,
    TokensAndEnvironment,
    Path,
}

impl Expansion {
    pub(crate) fn validate_tokens(self, mut value: &str) -> Result<()> {
        while let Some((_, rest)) = value.split_once('%') {
            let (_, tail) = self.token(rest)?;
            value = tail;
        }
        Ok(())
    }

    fn token(self, rest: &str) -> Result<(char, &str)> {
        let key = rest
            .chars()
            .next()
            .ok_or_else(|| Error::new(ErrorKind::Expansion, "trailing %"))?;
        if !self.rules().0.contains(key) {
            return Err(Error::new(
                ErrorKind::Expansion,
                format!("unsupported %{key} for {self:?}"),
            ));
        }
        Ok((key, &rest[key.len_utf8()..]))
    }

    fn rules(self) -> (&'static str, Substitution) {
        use Expansion::*;
        use Substitution::*;

        const COMMON: &str = "%CdhijkLlnpru";
        match self {
            HostName => ("%h", Tokens),
            User => ("%dhijkLlnpu", TokensAndEnvironment),
            ProxyJump | ProxyCommand => ("%hnpr", Tokens),
            KnownHostsCommand => ("%CdhijkLlnprufHIKt", TokensAndEnvironment),
            LocalCommand => ("%CdhijkLlnprufHIKtT", Tokens),
            IdentityFile | CertificateFile | ControlPath | IdentityAgent | ForwardAgent
            | RevokedHostKeys | UserKnownHostsFile => (COMMON, Path),
            SetEnv | VersionAddendum | Include => (COMMON, TokensAndEnvironment),
            ForwardSocket | RemoteCommand | MatchExec => (COMMON, Tokens),
        }
    }
}

impl LocalUser<'_> {
    pub(crate) fn expand_environment(&self, mut value: &str) -> Result<String> {
        let mut output = String::new();
        while let Some((prefix, rest)) = value.split_once("${") {
            output.push_str(prefix);
            let (replacement, tail) = self.variable(rest)?;
            output.push_str(&replacement);
            value = tail;
        }
        output.push_str(value);
        Ok(output)
    }

    fn variable<'a>(&self, rest: &'a str) -> Result<(Cow<'_, str>, &'a str)> {
        let (name, tail) = rest
            .split_once('}')
            .filter(|(name, _)| !name.is_empty())
            .ok_or_else(|| Error::new(ErrorKind::Expansion, "invalid environment substitution"))?;
        Ok((
            self.environment(name).ok_or_else(|| {
                Error::new(
                    ErrorKind::MissingContext,
                    format!("missing context for {name}"),
                )
            })?,
            tail,
        ))
    }
}

impl ResolvedHost {
    /// Returns the effective remote username, or `None` if it could not be determined.
    pub fn remote_user(&self) -> Option<&str> {
        (!self.user.is_empty()).then_some(self.user.as_str())
    }

    fn agent_variable(&self, key: Keyword) -> Option<&str> {
        let value = self.values(key.as_str()).first()?;
        if key == Keyword::IdentityAgent && value == "SSH_AUTH_SOCK" {
            return Some(value);
        }
        value
            .strip_prefix('$')
            .filter(|name| !name.starts_with('{'))
    }
}

fn jump_host(proxy: &Option<Proxy>) -> &str {
    match proxy {
        Some(Proxy::Jump(hops)) => hops.last().map(|hop| hop.hostname.as_str()).unwrap_or(""),
        _ => "",
    }
}

pub(crate) struct Bindings<'a> {
    local: &'a LocalUser<'a>,
    host: &'a str,
    original: &'a str,
    user: Option<&'a str>,
    port: &'a str,
    jump: &'a str,
    alias: &'a str,
}

impl<'a> Bindings<'a> {
    pub(crate) fn matching(
        options: &'a Options,
        host: &'a str,
        original: &'a str,
        local: &'a LocalUser<'a>,
    ) -> Self {
        Self {
            local,
            host,
            original,
            user: options.get(Keyword::User),
            port: options.get(Keyword::Port).unwrap_or("22"),
            jump: options.jump_host(),
            alias: options.get(Keyword::HostKeyAlias).unwrap_or(host),
        }
    }

    fn resolved(
        local: &'a LocalUser<'a>,
        host: &'a str,
        original: &'a str,
        port: &'a str,
        alias: Option<&'a str>,
    ) -> Self {
        Self {
            local,
            host,
            original,
            port,
            alias: alias.unwrap_or(original),
            user: None,
            jump: "",
        }
    }

    fn home(&self, user: &str) -> Result<&str> {
        let home = if user.is_empty() {
            self.local.home_dir().ok_or_else(|| {
                Error::new(
                    ErrorKind::MissingContext,
                    "missing context for home directory",
                )
            })?
        } else {
            self.local.named_home(user).ok_or_else(|| {
                Error::new(
                    ErrorKind::MissingContext,
                    format!("missing context for home directory of {user}"),
                )
            })?
        };
        home.to_str()
            .ok_or_else(|| Error::new(ErrorKind::Expansion, "non-UTF-8 home directory"))
    }

    pub(crate) fn expand(&self, directive: Expansion, mut value: &str) -> Result<String> {
        let (_, substitution) = directive.rules();
        let mut output = String::with_capacity(value.len());
        if substitution == Substitution::Path && value.starts_with('~') {
            let end = value.find('/').unwrap_or(value.len());
            let user = &value[1..end];
            let home = self.home(user)?;
            value = value[end..].trim_start_matches('/');
            output.push_str(home.trim_end_matches('/'));
            output.push('/');
        }
        while !value.is_empty() {
            if let Some(rest) = value.strip_prefix('%') {
                let (key, tail) = directive.token(rest)?;
                value = tail;
                let local = self.local;
                let remote_user = || match self.user {
                    Some("") => None,
                    Some(user) => Some(user),
                    None => local.username(),
                };
                let replacement = match key {
                    '%' => Some("%"),
                    'h' => Some(self.host),
                    'n' => Some(self.original),
                    'r' => remote_user(),
                    'p' => Some(self.port),
                    'k' => Some(self.alias),
                    'j' => Some(self.jump),
                    'd' => Some(self.home("")?),
                    'u' => local.username(),
                    'l' => local.hostname(),
                    'L' => local.hostname().and_then(|host| host.split('.').next()),
                    'i' => {
                        let uid = local.uid().ok_or_else(|| {
                            Error::new(ErrorKind::MissingContext, "missing context for %i")
                        })?;
                        write!(output, "{uid}").unwrap();
                        continue;
                    }
                    'C' => {
                        let mut hash = Sha1::new();
                        let (hostname, user) = local
                            .hostname()
                            .and_then(|host| remote_user().map(|user| (host, user)))
                            .ok_or_else(|| {
                                Error::new(ErrorKind::MissingContext, "missing context for %C")
                            })?;
                        for field in [hostname, self.host, self.port, user, self.jump] {
                            hash.update(field.as_bytes());
                        }
                        for byte in hash.finalize() {
                            write!(output, "{byte:02x}").unwrap();
                        }
                        continue;
                    }
                    _ => local.token(key),
                }
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::MissingContext,
                        format!("missing context for %{key}"),
                    )
                })?;
                output.push_str(replacement);
            } else if substitution != Substitution::Tokens
                && let Some(rest) = value.strip_prefix("${")
            {
                let (replacement, tail) = self.local.variable(rest)?;
                output.push_str(&replacement);
                value = tail;
            } else {
                let first = value.chars().next().unwrap().len_utf8();
                let end = value[first..]
                    .find(['%', '$'])
                    .map(|i| first + i)
                    .unwrap_or(value.len());
                output.push_str(&value[..end]);
                value = &value[end..];
            }
        }
        Ok(output)
    }

    fn apply<'b>(
        &self,
        origins: &Origins,
        kind: Expansion,
        values: impl IntoIterator<Item = &'b mut String>,
    ) -> Result<()> {
        for value in values {
            if !needs_expansion(value) {
                continue;
            }
            *value = self
                .expand(kind, value)
                .map_err(|e| origins.attach(kind.as_ref(), 0, e))?;
        }
        Ok(())
    }
}

pub(crate) fn needs_expansion(value: &str) -> bool {
    value.starts_with('~') || value.contains('%') || value.contains("${")
}

pub(crate) fn expand_config(
    host: &mut ResolvedHost,
    local: &LocalUser<'_>,
    origins: &Origins,
    configured_user: bool,
) -> Result<()> {
    use Expansion::*;

    let port = host.port.to_string();
    let mut bindings = Bindings::resolved(
        local,
        &host.hostname,
        &host.original_host,
        &port,
        host.host_key.host_key_alias.as_deref(),
    );
    bindings.jump = jump_host(&host.proxy);
    if configured_user {
        let user = bindings
            .expand(Expansion::User, &host.user)
            .map_err(|e| origins.attach(Expansion::User.as_ref(), 0, e))?;
        if user != host.user {
            validate_user(&user).map_err(|e| origins.attach(Expansion::User.as_ref(), 0, e))?;
            host.user = user;
        }
    }
    bindings.user = Some(&host.user);
    let defaults = host
        .values(Expansion::UserKnownHostsFile.as_ref())
        .is_empty();
    let connection = &mut host.connection;
    let forwarding = &mut host.forwarding;
    let session = &mut host.session;
    bindings.apply(origins, RemoteCommand, &mut session.remote_command)?;
    bindings.apply(origins, ControlPath, &mut connection.control_path)?;
    let agent = host
        .auth
        .identity_agent
        .as_mut()
        .filter(|v| !v.eq_ignore_ascii_case("none"));
    bindings.apply(origins, IdentityAgent, agent)?;
    bindings.apply(
        origins,
        RevokedHostKeys,
        &mut host.host_key.revoked_host_keys,
    )?;
    bindings.apply(origins, ForwardAgent, &mut forwarding.forward_agent_socket)?;
    bindings.apply(origins, VersionAddendum, &mut connection.version_addendum)?;
    let known_hosts = host
        .host_key
        .user_known_hosts_files
        .iter_mut()
        .filter(|path| !defaults || !path.starts_with('~') || local.home_dir().is_some());
    bindings.apply(origins, UserKnownHostsFile, known_hosts)?;
    for assignment in &mut session.set_env {
        if let Some((name, value)) = assignment.split_once('=') {
            let expanded = bindings
                .expand(Expansion::SetEnv, value)
                .map_err(|e| origins.attach(Expansion::SetEnv.as_ref(), 0, e))?;
            if expanded != value {
                assignment.replace_range(name.len() + 1.., &expanded);
            }
        }
    }
    for (key, rules) in [
        (Keyword::LocalForward, &mut forwarding.local_forwards),
        (Keyword::RemoteForward, &mut forwarding.remote_forwards),
    ] {
        for (index, rule) in rules.iter_mut().enumerate() {
            for endpoint in std::iter::once(&mut rule.listen).chain(&mut rule.destination) {
                if endpoint.contains('/') && endpoint.contains('%') {
                    *endpoint = bindings
                        .expand(Expansion::ForwardSocket, endpoint)
                        .map_err(|e| origins.attach(key.as_str(), index, e))?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn expand_paths(
    host: &mut ResolvedHost,
    local: &LocalUser<'_>,
    origins: &Origins,
    command: Option<&str>,
    trace: Option<&mut Trace>,
) -> Result<()> {
    if host.user.is_empty() {
        return Err(origins.attach(
            Expansion::User.as_ref(),
            0,
            Error::new(ErrorKind::MissingContext, "missing remote user"),
        ));
    }
    let port = host.port.to_string();
    let mut proxy_bindings = Bindings::resolved(
        local,
        &host.hostname,
        &host.original_host,
        &port,
        host.host_key.host_key_alias.as_deref(),
    );
    proxy_bindings.user = Some(&host.user);
    let bindings = Bindings {
        jump: jump_host(&host.proxy),
        ..proxy_bindings
    };
    let (identities, certificates) = trace
        .map(|t| (&mut t.identity_files, &mut t.certificate_files))
        .unzip();
    for (kind, files, mut entries) in [
        (
            Expansion::IdentityFile,
            &mut host.identity_files,
            identities,
        ),
        (
            Expansion::CertificateFile,
            &mut host.certificate_files,
            certificates,
        ),
    ] {
        let mut kept = 0;
        for index in 0..files.len() {
            if !files[index].eq_ignore_ascii_case("none") {
                files[kept] = bindings
                    .expand(kind, &files[index])
                    .map_err(|e| origins.attach(kind.as_ref(), index, e))?;
                if let Some(entries) = &mut entries {
                    entries.swap(kept, index);
                }
                kept += 1;
            }
        }
        files.truncate(kept);
        if let Some(entries) = entries {
            entries.truncate(kept);
        }
    }
    bindings.apply(
        origins,
        Expansion::LocalCommand,
        &mut host.session.local_command,
    )?;
    bindings.apply(
        origins,
        Expansion::KnownHostsCommand,
        &mut host.host_key.known_hosts_command,
    )?;
    let mut proxy = host.proxy.take();
    let bindings = proxy_bindings;
    match &mut proxy {
        Some(Proxy::Command(command)) => {
            bindings.apply(origins, Expansion::ProxyCommand, Some(command))?
        }
        Some(Proxy::Jump(hops)) => {
            let chain = host
                .values(Expansion::ProxyJump.as_ref())
                .first()
                .map(String::as_str)
                .unwrap_or_default();
            for (hop, raw) in hops.iter_mut().zip(chain.split(',')) {
                let uri = raw.starts_with("ssh://");
                if uri {
                    hop.hostname = escape_uri_octets(&hop.hostname);
                } else {
                    bindings.apply(origins, Expansion::ProxyJump, &mut hop.user)?;
                }
                bindings.apply(origins, Expansion::ProxyJump, Some(&mut hop.hostname))?;
            }
            crate::options::check_jump_loop(hops, &host.hostname, host.port, &host.user)
                .map_err(|e| origins.attach(Expansion::ProxyJump.as_ref(), 0, e))?;
        }
        None => {}
    }
    host.proxy = proxy;
    if let Some(name) = host.agent_variable(Keyword::IdentityAgent) {
        host.auth.identity_agent = Some(
            local
                .environment(name)
                .map(Cow::into_owned)
                .unwrap_or_else(|| "none".to_owned()),
        );
    }
    if let Some(name) = host.agent_variable(Keyword::ForwardAgent) {
        host.forwarding.forward_agent_socket = match (name, &host.auth.identity_agent) {
            ("SSH_AUTH_SOCK", Some(path)) if path == "none" => None,
            ("SSH_AUTH_SOCK", Some(path)) => Some(path.clone()),
            _ => local.environment(name).map(Cow::into_owned),
        };
    }
    if let Some(command) = command.filter(|value| !value.is_empty()) {
        host.session.remote_command = Some(command.to_owned());
    }
    Ok(())
}

fn escape_uri_octets(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for (index, c) in value.char_indices() {
        if c == '%'
            && value
                .as_bytes()
                .get(index + 1..index + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            escaped.push('%');
        }
        escaped.push(c);
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::{Bindings, Expansion, LocalUser};
    use crate::{
        ErrorKind, ResolvedHost, Result, SshConfig,
        options::Options,
        source::{FileSource, Local},
    };
    use std::{
        io,
        path::{Path, PathBuf},
    };

    fn bindings<'a>(
        host: &'a ResolvedHost,
        local: &'a LocalUser<'a>,
        port: &'a str,
    ) -> Bindings<'a> {
        Bindings {
            user: Some(&host.user),
            jump: super::jump_host(&host.proxy),
            ..Bindings::resolved(
                local,
                &host.hostname,
                &host.original_host,
                port,
                host.host_key.host_key_alias.as_deref(),
            )
        }
    }

    fn resolve(config: &SshConfig) -> Result<(ResolvedHost, LocalUser<'_>)> {
        let host = config.query("box").resolve()?;
        let local = LocalUser::new(config, false, &[]);
        Ok((host, local))
    }

    #[test]
    fn command_and_forward_expansion() -> Result<()> {
        let config = SshConfig::builder()
            .isolated()
            .env("KEY", "%r")
            .env("NESTED", "${KEY}")
            .local(Local {
                tokens: [('T', "tty".into()), ('f', "fingerprint".into())].into(),
                ..Default::default()
            })
            .parse("User demo")?;
        let (host, local) = resolve(&config)?;
        let port = host.port.to_string();
        let host = bindings(&host, &local, &port);
        assert_eq!(
            host.expand(Expansion::LocalCommand, "%T %f ${KEY}")?,
            "tty fingerprint ${KEY}"
        );
        assert_eq!(
            host.expand(Expansion::KnownHostsCommand, "%f ${KEY}")?,
            "fingerprint %r"
        );
        assert_eq!(
            host.expand(Expansion::KnownHostsCommand, "%T")
                .unwrap_err()
                .kind,
            ErrorKind::Expansion
        );
        assert_eq!(host.expand(Expansion::SetEnv, "${KEY}/%r")?, "%r/demo");
        let socket = local.expand_environment("${NESTED}/${KEY}/%r")?;
        assert_eq!(socket, "${KEY}/%r/%r");
        assert_eq!(
            host.expand(Expansion::ForwardSocket, &socket)?,
            "${KEY}/demo/demo"
        );
        assert_eq!(
            host.expand(Expansion::ProxyJump, "%d").unwrap_err().kind,
            ErrorKind::Expansion
        );
        Ok(())
    }

    #[test]
    fn identity_expansion_requires_only_referenced_context() -> Result<()> {
        let config = SshConfig::builder()
            .isolated()
            .local(Local {
                hostname: Some("client".into()),
                home: Some("/local".into()),
                ..Default::default()
            })
            .parse("Port 2200")?;
        let (host, local) = resolve(&config)?;
        let port = host.port.to_string();
        let host = bindings(&host, &local, &port);
        for raw in ["%r", "%C", "~unknown/key"] {
            assert_eq!(
                host.expand(Expansion::IdentityFile, raw).unwrap_err().kind,
                ErrorKind::MissingContext
            );
        }
        let config = SshConfig::builder()
            .isolated()
            .local(Local {
                user: Some("demo".into()),
                home: Some("/local".into()),
                named_homes: [
                    ("demo".into(), "/override/".into()),
                    ("other".into(), "/users/other".into()),
                    ("root".into(), "/".into()),
                ]
                .into(),
                ..Default::default()
            })
            .parse("Port 2200")?;
        let (host, local) = resolve(&config)?;
        let port = host.port.to_string();
        let host = bindings(&host, &local, &port);
        for (raw, path) in [
            ("~other/key", "/users/other/key"),
            ("%d/key", "/local/key"),
            ("~", "/local/"),
            ("~/", "/local/"),
            ("~//foo", "/local/foo"),
            ("~demo//key", "/override/key"),
            ("~demo", "/override/"),
            ("~root", "/"),
            ("~root//key", "/key"),
        ] {
            assert_eq!(host.expand(Expansion::IdentityFile, raw)?, path);
        }
        Ok(())
    }

    #[test]
    fn hostname_and_uid_are_discovered_only_for_relevant_tokens() -> Result<()> {
        let config = SshConfig::builder().parse("User demo\nUserKnownHostsFile none")?;
        let (host, local) = resolve(&config)?;
        let port = host.port.to_string();
        let host = bindings(&host, &local, &port);

        assert_eq!(host.expand(Expansion::IdentityFile, "%h-%p")?, "box-22");
        assert!(local.hostname_cache.get().is_none());
        assert!(local.uid_cache.get().is_none());
        let hostname = host.expand(Expansion::IdentityFile, "%l");
        match local.hostname_cache.get().unwrap() {
            Some(name) => assert_eq!(&hostname?, name),
            None => assert_eq!(hostname.unwrap_err().kind, ErrorKind::MissingContext),
        }
        assert!(local.uid_cache.get().is_none());
        let uid = host.expand(Expansion::IdentityFile, "%i");
        match local.uid_cache.get().unwrap() {
            Some(id) => assert_eq!(uid?, id.to_string()),
            None => assert_eq!(uid.unwrap_err().kind, ErrorKind::MissingContext),
        }
        let config = SshConfig::builder()
            .isolated()
            .local(Local {
                hostname: Some("client.example".into()),
                uid: Some(42),
                ..Default::default()
            })
            .parse("User demo")?;
        let (host, local) = resolve(&config)?;
        let port = host.port.to_string();
        let host = bindings(&host, &local, &port);
        assert_eq!(
            host.expand(Expansion::IdentityFile, "%l-%L-%i")?,
            "client.example-client-42"
        );
        assert!(local.hostname_cache.get().is_none());
        assert!(local.uid_cache.get().is_none());
        Ok(())
    }

    #[test]
    fn invalid_process_keys_are_missing_context() {
        let config = SshConfig::builder().parse("").unwrap();
        let local = LocalUser::new(&config, false, &[]);
        for name in ["BAD=KEY", "BAD\0KEY"] {
            assert_eq!(
                local
                    .expand_environment(&format!("${{{name}}}"))
                    .unwrap_err()
                    .kind,
                ErrorKind::MissingContext
            );
        }
    }

    #[test]
    fn explicit_remote_user_and_hostname_skip_account_discovery() -> Result<()> {
        let config = SshConfig::builder()
            .parse("HostName %h.example\nUser demo\nUserKnownHostsFile none")?;
        let (host, local) = resolve(&config)?;
        let options = Options::new(&config.query("box").user(&host.user), false)?;
        let bindings = Bindings::matching(&options, "box", "box", &local);
        assert_eq!(bindings.expand(Expansion::HostName, "%h")?, "box");
        assert_eq!(bindings.expand(Expansion::IdentityFile, "%r")?, "demo");
        assert_eq!(host.hostname, "box.example");
        assert_eq!(host.user, "demo");
        assert!(host.host_key.user_known_hosts_files.is_empty());
        assert!(local.account_cache.get().is_none());
        Ok(())
    }

    #[test]
    fn static_includes_do_not_discover_local_accounts() -> Result<()> {
        struct Unused;
        impl FileSource for Unused {
            fn read(&self, _: &Path) -> io::Result<String> {
                panic!("unexpected static read")
            }

            fn glob(&self, _: &Path) -> io::Result<Vec<PathBuf>> {
                panic!("unexpected static glob")
            }
        }
        for builder in [SshConfig::builder(), SshConfig::builder().isolated()] {
            let config = builder
                .file_source(Unused)
                .parse("Include child ~/child ~someone/child")?;
            assert!(!config.aliases()?.complete);
        }
        Ok(())
    }
}
