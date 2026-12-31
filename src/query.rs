use crate::{ResolvedHost, Result, SessionType, SshConfig, evaluate, options::Trace};
use std::path::PathBuf;

/// Evaluate SSH client configuration for one host with optional overrides.
/// Use [`Self::resolve_with_trace`] to collect provenance. Resolution executes no commands.
#[derive(Clone)]
pub struct Query<'a> {
    pub(crate) config: &'a SshConfig,
    pub(crate) host: &'a str,
    pub(crate) user: Option<&'a str>,
    pub(crate) port: Option<u16>,
    pub(crate) identities: Vec<PathBuf>,
    pub(crate) jump: Option<&'a str>,
    pub(crate) tag: Option<&'a str>,
    pub(crate) command: Option<&'a str>,
    pub(crate) session: Option<SessionType>,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) isolated: bool,
    pub(crate) expand_paths: bool,
}

impl<'a> Query<'a> {
    pub(crate) fn new(config: &'a SshConfig, host: &'a str) -> Self {
        Self {
            config,
            host,
            user: None,
            port: None,
            identities: Vec::new(),
            jump: None,
            tag: None,
            command: None,
            session: None,
            env: Vec::new(),
            isolated: false,
            expand_paths: false,
        }
    }

    /// Override the port before processing configuration. Zero fails before any includes.
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Override the remote user before processing configuration.
    pub fn user(mut self, user: &'a str) -> Self {
        self.user = Some(user);
        self
    }

    /// Add an identity before configured files, preserving call order.
    pub fn identity_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.identities.push(path.into());
        self
    }

    /// Select a jump chain before processing proxy directives.
    pub fn proxy_jump(mut self, chain: &'a str) -> Self {
        self.jump = Some(chain);
        self
    }

    /// Set the initial tag for Match tagged.
    pub fn tag(mut self, tag: &'a str) -> Self {
        self.tag = Some(tag);
        self
    }

    /// Supply literal text for Match command and the connection's remote command.
    /// A nonempty command conflicts with an active RemoteCommand directive.
    /// Only expanded results include this literal command.
    pub fn command(mut self, command: &'a str) -> Self {
        self.command = Some(command);
        self
    }

    /// Supply the session kind for Match sessiontype.
    pub fn session(mut self, session: SessionType) -> Self {
        self.session = Some(session);
        self
    }

    /// Override an environment variable for this lookup.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// Disable local discovery for this lookup.
    pub fn isolated(mut self) -> Self {
        self.isolated = true;
        self
    }

    /// Expand identity and certificate paths, agent selectors, proxy and command templates.
    /// This requires a remote user and preserves the selections in [`ResolvedHost::values`].
    pub fn expand_paths(mut self) -> Self {
        self.expand_paths = true;
        self
    }

    /// Resolve options without collecting provenance.
    /// The session contains the expanded file command. Use `values("remotecommand")`
    /// for the raw template or [`Self::expand_paths`] for the literal query command.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid directives, failed includes, or missing evaluation inputs.
    pub fn resolve(self) -> Result<ResolvedHost> {
        Ok(evaluate::resolve(&self, false)?.0)
    }

    /// Resolve options and retain the origin of each selected value.
    ///
    /// # Errors
    ///
    /// Returns the same evaluation errors as [`Self::resolve`].
    pub fn resolve_with_trace(self) -> Result<(ResolvedHost, Trace)> {
        let (host, trace) = evaluate::resolve(&self, true)?;
        Ok((host, trace.expect("tracing was enabled")))
    }
}
