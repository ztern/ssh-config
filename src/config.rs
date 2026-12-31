use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    Error, ErrorKind, Location, Query, ResolvedHost, Result, Section, SectionKind,
    document::Document,
    parser::Keyword,
    source::{self, FileSource, Local, LocalFiles, LocalUser, Paths},
};

/// Select configuration sources and defaults shared by independent host queries.
#[derive(Default)]
#[must_use]
pub struct Builder {
    local: Local,
    env: HashMap<String, String>,
    isolated: bool,
    resolver: Option<Arc<Resolver>>,
    exec: Option<Arc<ExecPredicate>>,
    source: Option<Arc<dyn FileSource>>,
    paths: Option<Paths>,
}

impl Builder {
    /// Select roots for [`Self::load`]. Without this call, loading tries `~/.ssh/config`
    /// and `/etc/ssh/ssh_config` where available. In isolation only an explicit home
    /// supplies a default root. Passing `Paths::default()` skips both roots.
    /// Directory overrides affect only relative includes for all input methods.
    ///
    /// ```
    /// use ssh_config::{SshConfig, source::{FileSource, Paths}};
    /// # use std::{io, path::{Path, PathBuf}};
    /// # struct Memory;
    /// # impl FileSource for Memory {
    /// #     fn read(&self, path: &Path) -> io::Result<String> {
    /// #         assert_eq!(path, Path::new("team.conf"));
    /// #         Ok("Host build\n  Port 2222".into())
    /// #     }
    /// #     fn glob(&self, _: &Path) -> io::Result<Vec<PathBuf>> { Ok(vec![]) }
    /// # }
    /// let config = SshConfig::builder()
    ///     .isolated()
    ///     .file_source(Memory)
    ///     .paths(Paths { user: Some("team.conf".into()), ..Default::default() })
    ///     .load()?;
    /// assert_eq!(config.resolve("build")?.port, 2222);
    /// # Ok::<(), ssh_config::Error>(())
    /// ```
    pub fn paths(mut self, paths: Paths) -> Self {
        self.paths = Some(paths);
        self
    }

    /// Choose the source for file reads, including deferred includes.
    pub fn file_source(mut self, source: impl FileSource + 'static) -> Self {
        self.source = Some(Arc::new(source));
        self
    }

    /// Disable discovery of local values, process variables and default directories.
    /// Explicit inputs still apply. File loads can read the configured paths.
    pub fn isolated(mut self) -> Self {
        self.isolated = true;
        self
    }

    /// Replace the local values used for matching and expansion.
    pub fn local(mut self, local: Local) -> Self {
        self.local = local;
        self
    }

    /// Set a variable for `${NAME}` expansion across queries without changing the process environment.
    /// A query can override this value with [`Query::env`](crate::Query::env).
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Resolve canonicalization candidates. Return the resolved name or `None` for a miss.
    pub fn resolver(
        mut self,
        resolver: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Some(Arc::new(resolver));
        self
    }

    /// Test expanded `Match exec` commands. Return `true` to match.
    /// The library never runs the command itself.
    pub fn exec_predicate(
        mut self,
        predicate: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.exec = Some(Arc::new(predicate));
        self
    }

    /// Parse text without reading files. Deferred includes require [`Self::file_source`].
    ///
    /// # Errors
    /// Returns a located error for malformed text.
    pub fn parse(self, text: &str) -> Result<SshConfig> {
        let mut config = self.build(false);
        config.documents.push(Document::parse("<memory>", text)?);
        config.user_count = 1;
        Ok(config)
    }

    /// Read one required user root, ignoring the configured root paths.
    /// The special path `none` disables all roots.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or parsed.
    pub fn from_path(self, path: impl AsRef<Path>) -> Result<SshConfig> {
        let path = path.as_ref();
        if path.as_os_str().eq_ignore_ascii_case("none") {
            return Ok(self.build(false));
        }
        let mut config = self.build(true);
        config.read_root(path, true)?;
        config.user_count = 1;
        Ok(config)
    }

    /// Load optional user and system roots in order, skipping absent files.
    ///
    /// # Errors
    /// Returns an error for other I/O failures or malformed root documents.
    pub fn load(mut self) -> Result<SshConfig> {
        let roots = self
            .paths
            .as_mut()
            .map(|p| (p.user.take(), p.system.take()));
        let mut config = self.build(true);
        let (user, system) = roots.unwrap_or_else(|| {
            let local = LocalUser::for_includes(&config.local, config.loaded_home.as_deref());
            (
                config.relative_path("config", ConfigKind::User, &local),
                config.relative_path("ssh_config", ConfigKind::System, &local),
            )
        });
        if let Some(path) = user {
            config.read_root(&path, false)?;
            config.user_count = config.documents.len();
        }
        if let Some(path) = system {
            config.read_root(&path, false)?;
        }
        Ok(config)
    }
}

impl Builder {
    fn build(mut self, load: bool) -> SshConfig {
        if load {
            self.source.get_or_insert_with(|| Arc::new(LocalFiles));
        }
        let loaded_home = if load && !self.isolated && self.local.home.is_none() {
            source::account().1
        } else {
            None
        };
        let paths = self.paths.unwrap_or_default();
        SshConfig {
            documents: Vec::new(),
            user_count: 0,
            source: self.source,
            loaded_home,
            user_ssh: paths.user_dir,
            system: paths
                .system_dir
                .or_else(|| (!self.isolated).then(|| "/etc/ssh".into())),
            local: self.local,
            env: self.env,
            isolated: self.isolated,
            resolver: self.resolver,
            exec: self.exec,
        }
    }
}

/// Concrete positive Host names in first appearance order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aliases {
    /// Unique literal names, excluding wildcard and negated patterns.
    pub names: Vec<String>,
    /// False if dynamic conditions or unavailable sources limit static discovery.
    pub complete: bool,
}

impl IntoIterator for Aliases {
    type Item = String;
    type IntoIter = std::vec::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.names.into_iter()
    }
}

impl<'a> IntoIterator for &'a Aliases {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.names.iter()
    }
}

type Resolver = dyn Fn(&str) -> Option<String> + Send + Sync;
type ExecPredicate = dyn Fn(&str) -> bool + Send + Sync;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigKind {
    User,
    System,
}

/// Parsed root documents and the source used for deferred includes.
#[derive(Clone)]
pub struct SshConfig {
    documents: Vec<Document>,
    user_count: usize,
    source: Option<Arc<dyn FileSource>>,
    loaded_home: Option<PathBuf>,
    user_ssh: Option<PathBuf>,
    system: Option<PathBuf>,
    pub(crate) local: Local,
    pub(crate) env: HashMap<String, String>,
    pub(crate) isolated: bool,
    pub(crate) resolver: Option<Arc<Resolver>>,
    pub(crate) exec: Option<Arc<ExecPredicate>>,
}

impl std::fmt::Debug for SshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConfig")
            .field("root_count", &self.documents.len())
            .field("user_count", &self.user_count)
            .field("has_source", &self.source.is_some())
            .finish_non_exhaustive()
    }
}

fn concrete_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('!') && !name.contains(['*', '?'])
}

fn static_include(path: &str) -> Option<std::borrow::Cow<'_, str>> {
    if path.contains("${") {
        return None;
    }
    if !path.contains('%') {
        return Some(path.into());
    }
    let mut decoded = String::with_capacity(path.len());
    let mut rest = path;
    while let Some((literal, tail)) = rest.split_once('%') {
        decoded.push_str(literal);
        decoded.push('%');
        rest = tail.strip_prefix('%')?;
    }
    decoded.push_str(rest);
    Some(decoded.into())
}

impl SshConfig {
    /// Configure sources and defaults before parsing text or loading files.
    /// Each query can override these defaults for one resolution.
    ///
    /// ```
    /// use ssh_config::SshConfig;
    ///
    /// let config = SshConfig::builder()
    ///     .isolated()
    ///     .env("ROLE", "build")
    ///     .parse("Host box\n  User ${ROLE}")?;
    /// let host = config.query("box").env("ROLE", "deploy").resolve()?;
    /// assert_eq!(host.user, "deploy");
    /// assert_eq!(config.resolve("box")?.user, "build");
    /// # Ok::<(), ssh_config::Error>(())
    /// ```
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Parse a user configuration in memory without reading files.
    ///
    /// Includes are deferred until evaluation. To enable them, use
    /// [`Builder::file_source`] before [`Builder::parse`].
    ///
    /// # Errors
    /// Returns a located error if the document is malformed.
    pub fn parse(text: &str) -> Result<Self> {
        Self::builder().parse(text)
    }

    /// Read a single required user configuration as with OpenSSH's `-F`.
    ///
    /// The special path `none` skips all files. Relative includes use the user's
    /// `~/.ssh` directory even when the root file is elsewhere.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or parsed.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().from_path(path)
    }

    /// Read `~/.ssh/config` followed by `/etc/ssh/ssh_config`, skipping absent files.
    /// The user file is skipped if the home directory is unavailable.
    ///
    /// # Errors
    /// Returns an error for other I/O failures or malformed root documents.
    pub fn load() -> Result<Self> {
        Self::builder().load()
    }

    /// Return the original root documents in evaluation order, including exact text.
    pub fn documents(&self) -> &[Document] {
        &self.documents
    }

    /// Iterate over root sections in evaluation order, preserving document boundaries.
    /// This never follows Include directives or runs Match predicates.
    ///
    /// ```
    /// use ssh_config::{SectionKind, SshConfig};
    ///
    /// let config = SshConfig::parse("User ci\nHost build\n  Port 2222")?;
    /// let mut sections = config.sections();
    /// assert!(matches!(sections.next().unwrap().kind, SectionKind::Global));
    /// assert!(matches!(sections.next().unwrap().kind, SectionKind::Host(_)));
    /// # Ok::<(), ssh_config::Error>(())
    /// ```
    pub fn sections(&self) -> impl Iterator<Item = Section<'_>> {
        self.documents.iter().flat_map(Document::sections)
    }

    /// Return each root `Host` section that explicitly names `host` once, even
    /// if the name appears several times in its header. Matching is case-sensitive.
    /// Wildcards, negated patterns and `HostName` values do not count.
    /// Use [`Self::resolve`] for effective options.
    ///
    /// ```
    /// use ssh_config::SshConfig;
    ///
    /// let config = SshConfig::parse("Host *\nHost build test\nHost build")?;
    /// assert_eq!(config.host_sections("build").count(), 2);
    /// assert_eq!(config.host_sections("Build").count(), 0);
    /// # Ok::<(), ssh_config::Error>(())
    /// ```
    pub fn host_sections<'a>(&'a self, host: &str) -> impl Iterator<Item = Section<'a>> {
        self.sections().filter(move |section| {
            matches!(
                section.kind,
                SectionKind::Host(names) if names.iter().any(|name| name == host && concrete_name(name))
            )
        })
    }

    /// Discover aliases without evaluating Match rules or expanding dynamic paths.
    /// Malformed included documents and source errors are returned with their include chain.
    pub fn aliases(&self) -> Result<Aliases> {
        let mut indices = HashMap::new();
        let mut complete = true;
        let local = LocalUser::for_includes(&self.local, self.loaded_home.as_deref());
        for (doc, kind) in self.roots() {
            complete &= self.scan(doc, kind, 0, &local, &mut indices)?;
        }
        let mut names = vec![String::new(); indices.len()];
        for (name, index) in indices {
            names[index] = name;
        }
        Ok(Aliases { names, complete })
    }

    /// Resolve with the configured defaults. Returns the same errors as [`Query::resolve`].
    pub fn resolve(&self, host: &str) -> Result<ResolvedHost> {
        self.query(host).resolve()
    }

    /// Start an independent query for the original host argument.
    pub fn query<'a>(&'a self, host: &'a str) -> Query<'a> {
        Query::new(self, host)
    }

    pub(crate) fn roots(&self) -> impl Iterator<Item = (&Document, ConfigKind)> {
        self.documents.iter().enumerate().map(|(i, d)| {
            let kind = if i < self.user_count {
                ConfigKind::User
            } else {
                ConfigKind::System
            };
            (d, kind)
        })
    }
}

impl SshConfig {
    fn read_root(&mut self, path: &Path, required: bool) -> Result<()> {
        let source = self.source.as_ref().ok_or_else(|| {
            Error::new(ErrorKind::MissingContext, "loading requires a file source")
        })?;
        match source.read(path) {
            Ok(text) => self.documents.push(Document::parse(path, text)?),
            Err(e) if !required && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::new(
                    ErrorKind::Io,
                    format!("{}: {e}", path.display()),
                ));
            }
        }
        Ok(())
    }

    fn relative_path(
        &self,
        path: &str,
        kind: ConfigKind,
        local: &LocalUser<'_>,
    ) -> Option<PathBuf> {
        if kind == ConfigKind::System {
            return self.system.as_ref().map(|base| base.join(path));
        }
        self.user_ssh
            .as_ref()
            .map(|base| base.join(path))
            .or_else(|| local.home_dir().map(|home| home.join(".ssh").join(path)))
    }

    pub(crate) fn anchor(
        &self,
        path: &str,
        kind: ConfigKind,
        local: &LocalUser<'_>,
    ) -> Result<PathBuf> {
        if path.is_empty() {
            return Err(Error::new(ErrorKind::MissingArgument, "empty Include path"));
        }
        if let Some(rest) = path.strip_prefix('~') {
            if kind == ConfigKind::System {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    "tilde in system Include",
                ));
            }
            let (name, suffix) = rest.split_once('/').unwrap_or((rest, ""));
            let home = if name.is_empty() {
                local.home_dir()
            } else {
                local.named_home(name)
            };
            return Ok(home
                .ok_or_else(|| Error::new(ErrorKind::MissingContext, "missing home directory"))?
                .join(suffix.trim_start_matches('/')));
        }
        if Path::new(path).is_absolute() {
            return Ok(path.into());
        }
        self.relative_path(path, kind, local)
            .ok_or_else(|| Error::new(ErrorKind::MissingContext, "missing Include base directory"))
    }

    fn scan(
        &self,
        doc: &Document,
        kind: ConfigKind,
        depth: usize,
        local: &LocalUser<'_>,
        indices: &mut HashMap<String, usize>,
    ) -> Result<bool> {
        let mut complete = true;
        for section in doc.sections() {
            let conditional = match section.kind {
                SectionKind::Global => false,
                SectionKind::Host(names) => {
                    for name in names {
                        if concrete_name(name) && !indices.contains_key(name) {
                            indices.insert(name.clone(), indices.len());
                        }
                    }
                    names != ["*"]
                }
                SectionKind::Match(args) => {
                    let conditional = !matches!(args, [arg] if arg.eq_ignore_ascii_case("all"));
                    complete &= !conditional;
                    conditional
                }
            };
            for d in section
                .directives
                .iter()
                .filter(|d| d.kind == Keyword::Include)
            {
                if conditional || self.source.is_none() {
                    complete &= d.args.is_empty();
                    continue;
                }
                for path in &d.args {
                    let Some(path) = static_include(path) else {
                        complete = false;
                        continue;
                    };
                    let anchored = match self.anchor(&path, kind, local) {
                        Ok(path) => path,
                        Err(e) if e.kind == ErrorKind::MissingContext => {
                            complete = false;
                            continue;
                        }
                        Err(e) => return Err(e.at(&d.location)),
                    };
                    self.visit(&anchored, depth, &d.location, |child| {
                        complete &= self.scan(child, kind, depth + 1, local, indices)?;
                        Ok(())
                    })
                    .map_err(|e| e.at(&d.location))?;
                }
            }
        }
        Ok(complete)
    }

    pub(crate) fn visit(
        &self,
        path: &Path,
        depth: usize,
        location: &Location,
        mut visit: impl FnMut(&Document) -> Result<()>,
    ) -> Result<()> {
        let source = self
            .source
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::MissingContext, "Include needs a file source"))?;
        let mut files = source
            .glob(path)
            .map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", path.display())))?;
        files.sort_unstable_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
        for file in files {
            if depth >= 16 {
                return Err(Error::new(
                    ErrorKind::IncludeDepth,
                    "Include nesting exceeds 16",
                ));
            }
            source
                .read(&file)
                .map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", file.display())))
                .and_then(|text| Document::parse(&file, text))
                .and_then(|doc| visit(&doc))
                .map_err(|mut e| {
                    e.include_chain.insert(0, location.clone());
                    e
                })?;
        }
        Ok(())
    }
}
