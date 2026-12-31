//! Sources for root files and deferred includes.

use std::{
    borrow::Cow,
    collections::HashMap,
    env, fs, io,
    net::IpAddr,
    path::{Path, PathBuf, is_separator},
    sync::OnceLock,
};

use crate::SshConfig;
pub use crate::config::Builder;

/// Optional roots for [`Builder::load`] and base directories for relative includes.
#[derive(Default, Clone, Debug)]
pub struct Paths {
    /// User root to read first. `None` skips it.
    pub user: Option<PathBuf>,
    /// System root to read after the user root. `None` skips it.
    pub system: Option<PathBuf>,
    /// Base for relative user includes. Defaults to `~/.ssh` when a home is available.
    pub user_dir: Option<PathBuf>,
    /// Base for relative system includes. Defaults to `/etc/ssh` unless isolated.
    pub system_dir: Option<PathBuf>,
}

/// Local values for matching and expansion across queries.
/// Unless isolated, resolution discovers missing user, home, hostname, UID and interface addresses locally.
#[derive(Default, Clone, Debug)]
pub struct Local {
    /// Local login name and default remote user.
    pub user: Option<String>,
    /// Home for `~` expansion and the default user configuration directory.
    pub home: Option<PathBuf>,
    /// Homes for `~name` expansion. Includes can also use the local user's own home.
    pub named_homes: HashMap<String, PathBuf>,
    /// Local hostname for percent expansion.
    pub hostname: Option<String>,
    /// Numeric local user ID for `%i`.
    pub uid: Option<u32>,
    /// Interface addresses for `Match localnetwork`. An empty list matches no network.
    pub networks: Option<Vec<IpAddr>>,
    /// Client release for `Match version`. Defaults to `OpenSSH_10.6p1` unless isolated,
    /// in which case an explicit release is required.
    pub version: Option<String>,
    /// Extra percent tokens keyed without the percent sign. Built-in tokens take precedence.
    pub tokens: HashMap<char, String>,
}

/// Synchronous configuration input. The caller sorts `glob` results lexicographically by full path.
pub trait FileSource: Send + Sync {
    /// Read one UTF-8 document. Return `NotFound` for absent optional files.
    fn read(&self, path: &Path) -> io::Result<String>;

    /// List paths matching an anchored pattern. No matches produce an empty list.
    fn glob(&self, pattern: &Path) -> io::Result<Vec<PathBuf>>;
}

/// Read files and expand glob patterns on the local filesystem.
#[derive(Clone, Copy, Debug)]
pub struct LocalFiles;

impl FileSource for LocalFiles {
    fn read(&self, path: &Path) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn glob(&self, pattern: &Path) -> io::Result<Vec<PathBuf>> {
        let text = pattern
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF-8 include path"))?;
        let Some(first) = text.find(|c| matches!(c, '*' | '?' | '[') || (cfg!(unix) && c == '\\'))
        else {
            return Ok(optional(fs::symlink_metadata(pattern))?
                .map(|_| normalized(pattern).to_owned())
                .into_iter()
                .collect());
        };
        let start = text[..first].rfind(is_separator).map_or(0, |i| i + 1);
        let prefix = Path::new(&text[..start]);
        let mut paths = vec![prefix.strip_prefix(".").unwrap_or(prefix).to_owned()];
        let mut literal = false;
        let mut parts = text[start..]
            .split(is_separator)
            .filter(|s| !s.is_empty())
            .peekable();
        while let Some(part) = parts.next() {
            let (part, is_literal) = component(part);
            literal = is_literal;
            if literal {
                for path in &mut paths {
                    path.push(part.as_ref());
                }
                continue;
            }
            let matcher = glob::Pattern::new(&part).map_err(io::Error::other)?;
            let intermediate = parts.peek().is_some();
            let mut hits = Vec::new();
            for path in paths {
                let dir = if path.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    &path
                };
                let Some(entries) = optional(fs::read_dir(dir))? else {
                    continue;
                };
                for entry in entries {
                    let Some(entry) = optional(entry)? else {
                        continue;
                    };
                    let name = entry.file_name();
                    if let Some(name) = name.to_str()
                        && (!name.starts_with('.') || part.starts_with('.'))
                        && matcher.matches(name)
                    {
                        if intermediate
                            && !optional(entry.file_type())?
                                .is_some_and(|kind| kind.is_dir() || kind.is_symlink())
                        {
                            continue;
                        }
                        hits.push(path.join(name));
                    }
                }
            }
            paths = hits;
        }
        let directories = text.ends_with(is_separator);
        if !literal && !directories {
            return Ok(paths);
        }
        let mut hits = Vec::new();
        for path in paths {
            let exists = if directories {
                optional(fs::metadata(&path))?.is_some_and(|m| m.is_dir())
            } else {
                optional(fs::symlink_metadata(&path))?.is_some()
            };
            if exists {
                hits.push(path);
            }
        }
        Ok(hits)
    }
}

fn normalized(path: &Path) -> &Path {
    match path.strip_prefix(".") {
        Ok(rest) if !rest.as_os_str().is_empty() => rest,
        _ => path.components().as_path(),
    }
}

fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn component(part: &str) -> (Cow<'_, str>, bool) {
    let escaped = cfg!(unix) && part.contains('\\');
    if !escaped && !part.contains("**") {
        return (Cow::Borrowed(part), !part.contains(['*', '?', '[']));
    }
    let mut pattern = String::with_capacity(part.len());
    let mut literal = true;
    let mut chars = part.chars().peekable();
    while let Some(c) = chars.next() {
        if cfg!(unix) && c == '\\' {
            let quoted = chars.next().unwrap_or('\\');
            if !literal && matches!(quoted, '*' | '?' | '[' | ']') {
                pattern.extend(['[', quoted, ']']);
            } else {
                pattern.push(quoted);
            }
            continue;
        }
        if literal && matches!(c, '*' | '?' | '[') {
            if escaped {
                pattern = glob::Pattern::escape(&pattern);
            }
            literal = false;
        }
        pattern.push(c);
        match c {
            '*' => while chars.next_if_eq(&'*').is_some() {},
            '[' => {
                pattern.extend(chars.next_if_eq(&'!'));
                pattern.extend(chars.next());
                for c in chars.by_ref() {
                    pattern.push(c);
                    if c == ']' {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    (Cow::Owned(pattern), literal)
}

pub(crate) struct LocalUser<'a> {
    local: &'a Local,
    loaded_home: Option<&'a Path>,
    env: Option<&'a HashMap<String, String>>,
    overrides: &'a [(String, String)],
    pub(crate) isolated: bool,
    pub(crate) account_cache: OnceLock<(Option<String>, Option<PathBuf>)>,
    pub(crate) hostname_cache: OnceLock<Option<String>>,
    pub(crate) uid_cache: OnceLock<Option<u32>>,
}

impl<'a> LocalUser<'a> {
    pub(crate) fn new(
        config: &'a SshConfig,
        isolated: bool,
        overrides: &'a [(String, String)],
    ) -> Self {
        Self {
            env: Some(&config.env),
            overrides,
            isolated: isolated || config.isolated,
            ..Self::for_includes(&config.local, None)
        }
    }

    pub(crate) fn for_includes(local: &'a Local, loaded_home: Option<&'a Path>) -> Self {
        Self {
            local,
            loaded_home,
            env: None,
            overrides: &[],
            isolated: true,
            account_cache: OnceLock::new(),
            hostname_cache: OnceLock::new(),
            uid_cache: OnceLock::new(),
        }
    }

    pub(crate) fn username(&self) -> Option<&str> {
        self.local.user.as_deref().or_else(|| {
            if self.isolated {
                return None;
            }
            self.account_cache.get_or_init(account).0.as_deref()
        })
    }

    pub(crate) fn home_dir(&self) -> Option<&Path> {
        self.local.home.as_deref().or(self.loaded_home).or_else(|| {
            if self.isolated {
                return None;
            }
            self.account_cache.get_or_init(account).1.as_deref()
        })
    }

    pub(crate) fn named_home(&self, name: &str) -> Option<&Path> {
        self.local
            .named_homes
            .get(name)
            .map(PathBuf::as_path)
            .or_else(|| {
                self.username()
                    .filter(|user| *user == name)
                    .and_then(|_| self.home_dir())
            })
    }

    pub(crate) fn hostname(&self) -> Option<&str> {
        self.local.hostname.as_deref().or_else(|| {
            if self.isolated {
                return None;
            }
            self.hostname_cache.get_or_init(hostname).as_deref()
        })
    }

    pub(crate) fn uid(&self) -> Option<u32> {
        self.local.uid.or_else(|| {
            if self.isolated {
                return None;
            }
            *self.uid_cache.get_or_init(uid)
        })
    }

    pub(crate) fn environment(&self, name: &str) -> Option<Cow<'_, str>> {
        if let Some(value) = self
            .overrides
            .iter()
            .rev()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
            .or_else(|| self.env?.get(name))
        {
            return Some(Cow::Borrowed(value));
        }
        if self.isolated || name.is_empty() || name.contains(['=', '\0']) {
            return None;
        }
        env::var(name).ok().map(Cow::Owned)
    }

    pub(crate) fn token(&self, key: char) -> Option<&str> {
        self.local.tokens.get(&key).map(String::as_str)
    }
}

pub(crate) fn account() -> (Option<String>, Option<PathBuf>) {
    #[cfg(all(unix, not(target_os = "redox")))]
    {
        use nix::unistd::{Uid, User};
        if let Ok(Some(user)) = User::from_uid(Uid::current()) {
            return (
                Some(user.name).filter(|name| !name.is_empty()),
                Some(user.dir).filter(|path| !path.as_os_str().is_empty()),
            );
        }
    }
    (
        ["USER", "USERNAME", "LOGNAME"]
            .into_iter()
            .find_map(|key| env::var(key).ok().filter(|name| !name.is_empty())),
        env::home_dir().filter(|path| !path.as_os_str().is_empty()),
    )
}

fn hostname() -> Option<String> {
    #[cfg(unix)]
    if let Some(name) = nix::unistd::gethostname()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.is_empty())
    {
        return Some(name);
    }
    #[cfg(windows)]
    if let Ok(name) = env::var("COMPUTERNAME")
        && !name.is_empty()
    {
        return Some(name);
    }
    env::var("HOSTNAME").ok().filter(|name| !name.is_empty())
}

fn uid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(nix::unistd::Uid::current().as_raw())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "android",
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "illumos",
    target_os = "solaris",
    target_os = "hurd"
))]
pub(crate) fn networks() -> Option<Vec<IpAddr>> {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};

    let addresses = getifaddrs()
        .ok()?
        .filter(|interface| interface.flags.contains(InterfaceFlags::IFF_UP))
        .filter_map(|interface| {
            let address = interface.address?;
            if let Some(ip) = address.as_sockaddr_in() {
                return Some(IpAddr::V4(ip.ip()));
            }
            address.as_sockaddr_in6().map(|ip| IpAddr::V6(ip.ip()))
        })
        .collect::<Vec<_>>();
    Some(addresses)
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "android",
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "illumos",
    target_os = "solaris",
    target_os = "hurd"
)))]
pub(crate) fn networks() -> Option<Vec<IpAddr>> {
    None
}
