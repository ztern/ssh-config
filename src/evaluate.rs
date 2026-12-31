use crate::{
    Error, ErrorKind, Query, ResolvedHost, Result, SectionKind, SessionType,
    config::ConfigKind,
    document::{Directive, Document, KeywordStatus},
    expand::{Bindings, Expansion, expand_config, expand_paths},
    options::{Options, Trace},
    parser::{Criterion, Keyword},
    pattern::{list, list_ignore_ascii_case, patterns},
    source::{LocalUser, networks},
};
use std::{borrow::Cow, cell::OnceCell, net::IpAddr};

pub(crate) fn resolve(query: &Query<'_>, trace: bool) -> Result<(ResolvedHost, Option<Trace>)> {
    if query.host.is_empty()
        || query.host.starts_with('-')
        || query
            .host
            .chars()
            .any(|c| c.is_ascii_control() || "'`\"$\\;&<>|(){}, ".contains(c))
    {
        return Err(Error::new(ErrorKind::InvalidValue, "invalid host argument"));
    }
    let options = Options::new(query, trace)?;
    Evaluation {
        query,
        local: &LocalUser::new(query.config, query.isolated, &query.env),
        host: Cow::Borrowed(query.host),
        expanded_host: OnceCell::new(),
        final_pass: false,
        want_final: false,
        options,
        networks: OnceCell::new(),
    }
    .run()
}

struct Evaluation<'a> {
    query: &'a Query<'a>,
    local: &'a LocalUser<'a>,
    host: Cow<'a, str>,
    expanded_host: OnceCell<String>,
    final_pass: bool,
    networks: OnceCell<Option<Vec<IpAddr>>>,
    options: Options,
    want_final: bool,
}

impl Evaluation<'_> {
    fn run(mut self) -> Result<(ResolvedHost, Option<Trace>)> {
        self.process_config_files()?;
        let canonicalize = matches!(
            self.options.get(Keyword::CanonicalizeHostname),
            Some("yes" | "always")
        );
        self.host = Cow::Owned(self.canonicalize().map_err(|e| {
            let key = if canonicalize {
                Keyword::CanonicalizeHostname.as_str()
            } else {
                Keyword::CanonicalizePermittedCnames.as_str()
            };
            self.options.origins.attach(key, 0, e)
        })?);
        if self.want_final || canonicalize {
            self.final_pass = true;
            self.process_config_files()?;
        }
        self.finish()
    }

    fn finish(self) -> Result<(ResolvedHost, Option<Trace>)> {
        let query = self.query;
        let (mut host, mut trace, origins) =
            self.options
                .finish(query.host, self.host.into_owned(), self.local)?;
        let command = query.command.is_some_and(|value| !value.is_empty());
        if command && host.session.remote_command.is_some() {
            return Err(origins.attach(
                Keyword::RemoteCommand.as_str(),
                0,
                Error::new(
                    ErrorKind::InvalidValue,
                    "cannot specify both a query command and RemoteCommand",
                ),
            ));
        }
        let configured_user =
            query.user.is_none() && !host.values(Keyword::User.as_str()).is_empty();
        expand_config(&mut host, self.local, &origins, configured_user)?;
        if let Some(kind) = query.session {
            host.session.session_type = kind;
        } else if host.session.session_type == SessionType::Shell
            && (command
                || host
                    .session
                    .remote_command
                    .as_ref()
                    .is_some_and(|value| !value.is_empty()))
        {
            host.session.session_type = SessionType::Exec;
        }
        if query.expand_paths {
            expand_paths(
                &mut host,
                self.local,
                &origins,
                query.command,
                trace.as_mut(),
            )?;
        }
        Ok((host, trace))
    }

    fn process_config_files(&mut self) -> Result<()> {
        for (doc, kind) in self.query.config.roots() {
            self.document(doc, kind, true)?;
        }
        Ok(())
    }

    fn initial_host(&self) -> Result<Cow<'_, str>> {
        let Some(template) = self.options.get(Keyword::HostName) else {
            return Ok(Cow::Borrowed(&self.host));
        };
        if !template.contains('%') {
            return Ok(Cow::Borrowed(template));
        }
        Bindings::matching(&self.options, &self.host, self.query.host, self.local)
            .expand(Expansion::HostName, template)
            .map(Cow::Owned)
    }

    fn effective_host(&self) -> Result<&str> {
        if self.final_pass {
            return Ok(&self.host);
        }
        if let Some(host) = self.expanded_host.get() {
            return Ok(host);
        }
        match self.initial_host()? {
            Cow::Borrowed(host) => Ok(host),
            Cow::Owned(host) => Ok(self.expanded_host.get_or_init(|| host)),
        }
    }

    fn expand_current(&self, kind: Expansion, value: &str) -> Result<String> {
        let host = self.effective_host()?;
        Bindings::matching(&self.options, host, self.query.host, self.local).expand(kind, value)
    }

    fn document(&mut self, doc: &Document, kind: ConfigKind, enabled: bool) -> Result<()> {
        for section in doc.sections() {
            let active = match section.kind {
                SectionKind::Global => enabled,
                SectionKind::Host(args) => {
                    enabled && patterns(args.iter().map(String::as_str), &self.host, false)
                }
                SectionKind::Match(_) => {
                    let header = section.header.expect("Match section has a header");
                    self.matches(header, enabled)
                        .map_err(|e| e.at(&header.location))?
                }
            };
            for d in section.directives {
                self.directive(d, kind, active)
                    .map_err(|e| e.at(&d.location))?;
            }
        }
        Ok(())
    }

    fn directive(&mut self, d: &Directive, kind: ConfigKind, active: bool) -> Result<()> {
        let key = d.keyword.as_str();
        match d.status {
            KeywordStatus::Ignored => return Ok(()),
            KeywordStatus::Unknown | KeywordStatus::Unsupported => {
                if self
                    .options
                    .get(Keyword::IgnoreUnknown)
                    .is_some_and(|mask| list_ignore_ascii_case(mask, key))
                {
                    return Ok(());
                }
                let kind = if d.status == KeywordStatus::Unknown {
                    ErrorKind::UnknownKeyword
                } else {
                    ErrorKind::Unsupported
                };
                return Err(Error::new(
                    kind,
                    format!("unsupported configuration option {key}"),
                ));
            }
            KeywordStatus::Active => {}
        }
        if d.kind == Keyword::Include {
            for arg in &d.args {
                let path = self.expand_current(Expansion::Include, arg)?;
                let path = self.query.config.anchor(&path, kind, self.local)?;
                let depth = self.options.origins.chain.len();
                self.options.origins.chain.push(d.location.clone());
                self.query
                    .config
                    .visit(&path, depth, &d.location, |child| {
                        self.document(child, kind, active)
                    })?;
                self.options.origins.chain.pop();
            }
            return Ok(());
        }

        let frozen = self.final_pass
            && matches!(
                d.kind,
                Keyword::HostName
                    | Keyword::CanonicalizeHostname
                    | Keyword::CanonicalizeMaxDots
                    | Keyword::CanonicalizeFallbackLocal
            );
        self.options.apply(d, active && !frozen, kind, self.local)
    }

    fn matches(&mut self, d: &Directive, enabled: bool) -> Result<bool> {
        let conditions = d.conditions();
        self.want_final |= conditions
            .iter()
            .any(|condition| !condition.negated && matches!(condition.kind, Criterion::Final));
        if !enabled {
            return Ok(false);
        }
        let query = self.query;
        let isolated = self.local.isolated;
        let command = query.command.or((!isolated).then_some(""));
        for condition in conditions {
            let criterion = &condition.kind;
            let arg = condition.argument(&d.args);
            let matched = match criterion {
                Criterion::All => Some(true),
                Criterion::Canonical | Criterion::Final => Some(self.final_pass),
                Criterion::Host => Some(list_ignore_ascii_case(arg, self.effective_host()?)),
                Criterion::OriginalHost => Some(list_ignore_ascii_case(arg, query.host)),
                Criterion::User => self
                    .options
                    .get(Keyword::User)
                    .or_else(|| self.local.username())
                    .map(|value| list(arg, value)),
                Criterion::LocalUser => self.local.username().map(|value| list(arg, value)),
                Criterion::Version => query
                    .config
                    .local
                    .version
                    .as_deref()
                    .or((!isolated).then_some("OpenSSH_10.6p1"))
                    .map(|value| list(arg, value)),
                Criterion::LocalNetwork(cidrs) => {
                    let networks = query.config.local.networks.as_deref().or_else(|| {
                        if isolated {
                            return None;
                        }
                        self.networks.get_or_init(networks).as_deref()
                    });
                    networks.map(|addresses| {
                        cidrs
                            .iter()
                            .any(|cidr| addresses.iter().any(|addr| cidr.contains(addr)))
                    })
                }
                Criterion::Tagged | Criterion::Command => {
                    let value = if matches!(criterion, Criterion::Tagged) {
                        self.options
                            .get(Keyword::Tag)
                            .or((!isolated || query.tag.is_some()).then_some(""))
                    } else {
                        command
                    };
                    value.map(|value| {
                        if value.is_empty() {
                            arg.is_empty()
                        } else {
                            list(arg, value)
                        }
                    })
                }
                Criterion::SessionType => query
                    .session
                    .map(SessionType::as_str)
                    .or_else(|| match self.options.get(Keyword::SessionType) {
                        Some(s) if s.eq_ignore_ascii_case("none") => Some("none"),
                        Some(s) if s.eq_ignore_ascii_case("subsystem") => Some("subsystem"),
                        _ => {
                            command.map(|command| if command.is_empty() { "shell" } else { "exec" })
                        }
                    })
                    .map(|value| list(arg, value)),
                Criterion::Exec => match &query.config.exec {
                    Some(exec) => Some(exec(&self.expand_current(Expansion::MatchExec, arg)?)),
                    None => None,
                },
            }
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::MissingContext,
                    format!("missing context for {}", criterion.as_ref()),
                )
            })?;
            if matched == condition.negated {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn canonicalize(&mut self) -> Result<String> {
        let mut host = match self.expanded_host.take() {
            Some(host) => host,
            None => self.initial_host()?.into_owned(),
        };
        if let Ok(addr) = host.parse::<IpAddr>() {
            return Ok(addr.to_string());
        }
        if let Some((addr, scope)) = host.split_once('%')
            && let Ok(addr) = addr.parse::<std::net::Ipv6Addr>()
        {
            return Ok(format!("{addr}%{scope}"));
        }
        host.make_ascii_lowercase();
        let mode = self
            .options
            .get(Keyword::CanonicalizeHostname)
            .unwrap_or("no");
        let proxy = [Keyword::ProxyJump, Keyword::ProxyCommand]
            .into_iter()
            .any(|key| {
                self.options
                    .get(key)
                    .is_some_and(|s| !s.eq_ignore_ascii_case("none"))
            });
        let enabled = !mode.eq_ignore_ascii_case("no") && !mode.eq_ignore_ascii_case("false");
        if proxy && !mode.eq_ignore_ascii_case("always") {
            return Ok(host);
        }
        let lookup = |name: &str| {
            self.query
                .config
                .resolver
                .as_ref()
                .map(|resolve| resolve(name))
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::MissingContext,
                        "missing context for canonicalization resolver",
                    )
                })
        };
        let dots = self
            .options
            .get(Keyword::CanonicalizeMaxDots)
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        if enabled && (host.ends_with('.') || host.matches('.').count() <= dots) {
            if host.ends_with('.') {
                if let Some(cname) = lookup(&host)? {
                    return Ok(self.follow(&host[..host.len() - 1], &cname));
                }
            } else {
                for domain in self.options.all(Keyword::CanonicalDomains) {
                    if domain.eq_ignore_ascii_case("none") {
                        break;
                    }
                    let candidate = format!("{host}.{domain}.");
                    if let Some(cname) = lookup(&candidate)? {
                        return Ok(self.follow(&candidate[..candidate.len() - 1], &cname));
                    }
                }
            }
            if self
                .options
                .get(Keyword::CanonicalizeFallbackLocal)
                .is_some_and(|v| v.eq_ignore_ascii_case("no") || v.eq_ignore_ascii_case("false"))
            {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!("could not canonicalize {host}"),
                ));
            }
        }
        if self
            .options
            .all(Keyword::CanonicalizePermittedCnames)
            .iter()
            .any(|s| !s.eq_ignore_ascii_case("none"))
        {
            if let Some(cname) = lookup(&host)? {
                return Ok(if enabled {
                    self.follow(&host, &cname)
                } else {
                    host
                });
            }
            if !proxy {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!("could not canonicalize {host}"),
                ));
            }
        }
        Ok(host)
    }

    fn follow(&self, name: &str, cname: &str) -> String {
        let cname = cname.trim_end_matches('.');
        if !cname.is_empty()
            && self
                .options
                .all(Keyword::CanonicalizePermittedCnames)
                .iter()
                .any(|rule| {
                    if rule.eq_ignore_ascii_case("none") {
                        return false;
                    }
                    let (source, target) = rule.split_once(':').unwrap_or((rule, "*"));
                    list_ignore_ascii_case(source, name) && list_ignore_ascii_case(target, cname)
                })
        {
            cname.to_ascii_lowercase()
        } else {
            name.to_ascii_lowercase()
        }
    }
}
