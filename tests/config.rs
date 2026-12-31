use ssh_config::{
    ErrorKind, Origin, Proxy, Result, SectionKind, SshConfig,
    source::{FileSource, Local, LocalFiles, Paths},
};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
struct Files {
    entries: BTreeMap<PathBuf, String>,
    calls: Arc<Mutex<Vec<PathBuf>>>,
}

impl FileSource for Files {
    fn read(&self, path: &Path) -> io::Result<String> {
        self.calls.lock().unwrap().push(path.to_owned());
        self.entries
            .get(path)
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn glob(&self, pattern: &Path) -> io::Result<Vec<PathBuf>> {
        self.calls.lock().unwrap().push(pattern.to_owned());
        if pattern.file_name().is_none_or(|name| name != "*") {
            return Ok(if self.entries.contains_key(pattern) {
                vec![pattern.to_owned()]
            } else {
                Vec::new()
            });
        }
        Ok(self
            .entries
            .keys()
            .rev()
            .filter(|path| path.parent() == pattern.parent())
            .cloned()
            .collect())
    }
}

impl Files {
    fn add(mut self, path: &str, text: &str) -> Self {
        self.entries.insert(path.into(), text.into());
        self
    }
}

#[test]
fn root_sections_preserve_document_boundaries_without_reading_includes() -> Result<()> {
    let files = Files::default()
        .add(
            "/user",
            "# start\r\nInclude /extra\r\nHost box other box # names\r\n  Port 2200\r\n",
        )
        .add("/system", "User private-sentinel\nHost box\n  Port 3300")
        .add("/extra", "Host box\n  Port 4400");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .paths(Paths {
            user: Some("/user".into()),
            system: Some("/system".into()),
            ..Default::default()
        })
        .load()?;
    let debug = format!("{config:?}");
    assert!(debug.contains("root_count: 2"));
    assert!(!debug.contains("private-sentinel"));
    let sections = config.sections().collect::<Vec<_>>();
    assert_eq!(sections.len(), 4);
    assert!(matches!(sections[0].kind, SectionKind::Global));
    assert_eq!(sections[0].directives[0].keyword, "include");
    assert_eq!(sections[1].directives.len(), 1);
    assert_eq!(sections[1].header.unwrap().location.line, 3);
    assert!(matches!(sections[2].kind, SectionKind::Global));
    assert_eq!(sections[2].directives[0].keyword, "user");
    let ports = config
        .host_sections("box")
        .map(|section| section.directives[0].args[0].as_str())
        .collect::<Vec<_>>();
    assert_eq!(ports, ["2200", "3300"]);
    assert_eq!(config.host_sections("other").count(), 1);
    assert_eq!(files.calls.lock().unwrap().len(), 2);
    let (host, trace) = config.query("box").port(5500).resolve_with_trace()?;
    assert_eq!(host.port, 5500);
    assert_eq!(trace.port, Origin::CommandLine);
    assert!(files.calls.lock().unwrap().len() > 2);
    Ok(())
}

#[test]
fn host_sections_require_an_exact_positive_name() -> Result<()> {
    let config = SshConfig::builder()
        .isolated()
        .exec_predicate(|_| panic!("raw lookup evaluated Match"))
        .parse(
            "Host * b?x !box\nHost alias\n HostName box\nMatch exec false\nHost box !box\nHost Box",
        )?;
    for name in ["*", "b?x", "!box", "BOX"] {
        assert_eq!(config.host_sections(name).count(), 0);
    }
    assert_eq!(config.host_sections("box").count(), 1);
    let section = config.host_sections(&format!("{}ox", "b")).next().unwrap();
    assert_eq!(section.header.unwrap().location.line, 5);
    Ok(())
}

#[test]
fn memory_and_static_aliases() -> Result<()> {
    let text = "Include parts/*\r\nHost a !excluded *.test b a ?\r\n  Include conditional\r\nMatch exec false\r\n  Include %h\r\n";
    let config = SshConfig::parse(text)?;
    assert_eq!(config.documents()[0].text, text);
    let aliases = config.aliases()?;
    assert_eq!(aliases.names, ["a", "b"]);
    assert!(!aliases.complete);
    assert_eq!(
        config.resolve("a").unwrap_err().kind,
        ErrorKind::MissingContext
    );
    let files = Files::default()
        .add("/u/.ssh/parts/b", "Host b")
        .add("/u/.ssh/parts/a", "Host first")
        .add("/u/.ssh/conditional", "Host hidden");
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            home: Some("/u".into()),
            ..Default::default()
        })
        .file_source(files.clone())
        .parse(text)?;
    assert!(files.calls.lock().unwrap().is_empty());
    let aliases = config.aliases()?;
    assert_eq!(aliases.names, ["first", "b", "a"]);
    assert!(!aliases.complete);
    assert_eq!(files.calls.lock().unwrap().len(), 3);
    assert_eq!(aliases.names.len(), 3);
    assert!(!aliases.names.is_empty());
    assert!(aliases.names.iter().eq(&aliases));
    assert_eq!(aliases.into_iter().collect::<Vec<_>>(), ["first", "b", "a"]);
    Ok(())
}

#[test]
fn memory_includes_use_home_only_during_resolution() -> Result<()> {
    let mut files = Files::default();
    let text = "Include ~/custom relative";
    for path in ["~/custom", "relative"] {
        let config = SshConfig::builder()
            .isolated()
            .env("HOME", "/ignored")
            .file_source(files.clone())
            .parse(&format!("Include {path}"))?;
        assert!(!config.aliases()?.complete);
        assert_eq!(
            config.resolve("host").unwrap_err().kind,
            ErrorKind::MissingContext
        );
    }
    assert!(files.calls.lock().unwrap().is_empty());
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("alice".into()),
            home: Some("/home/alice".into()),
            ..Default::default()
        })
        .env("HOME", "/ignored")
        .file_source(Files::default().add("/home/alice/custom", "Host host\n User alice"))
        .parse("Include ~alice/custom")?;
    assert_eq!(config.aliases()?.names, ["host"]);
    assert_eq!(config.resolve("host")?.user, "alice");

    #[cfg(all(unix, not(target_os = "redox")))]
    let home = nix::unistd::User::from_uid(nix::unistd::Uid::current())
        .ok()
        .flatten()
        .map(|user| user.dir)
        .or_else(std::env::home_dir);
    #[cfg(not(all(unix, not(target_os = "redox"))))]
    let home = std::env::home_dir();
    let Some(home) = home.filter(|path| !path.as_os_str().is_empty()) else {
        return Ok(());
    };
    files
        .entries
        .insert(home.join("custom"), "User virtual".into());
    files
        .entries
        .insert(home.join(".ssh/relative"), "Port 2223".into());
    let config = SshConfig::builder()
        .env("HOME", "/ignored")
        .file_source(files.clone())
        .parse(text)?;
    assert!(!config.aliases()?.complete);
    assert!(files.calls.lock().unwrap().is_empty());
    let host = config.resolve("host")?;
    assert_eq!(host.user, "virtual");
    assert_eq!(host.port, 2223);
    files.calls.lock().unwrap().clear();
    assert!(!config.aliases()?.complete);
    assert!(files.calls.lock().unwrap().is_empty());

    files
        .entries
        .insert(home.join("custom"), "Host first".into());
    files
        .entries
        .insert(home.join(".ssh/relative"), "Host second".into());
    files.entries.insert(home.join(".ssh/config"), text.into());
    let files = files.add("/config", text);
    let builder = || {
        SshConfig::builder()
            .env("HOME", "/ignored")
            .file_source(files.clone())
    };
    for config in [builder().from_path("/config")?, builder().load()?] {
        let aliases = config.aliases()?;
        assert!(aliases.complete);
        assert_eq!(aliases.names, ["first", "second"]);
        assert_eq!(
            config.query("box").isolated().resolve().unwrap_err().kind,
            ErrorKind::MissingContext
        );
    }
    Ok(())
}

#[test]
fn isolated_queries_only_expand_explicit_home_directories() -> Result<()> {
    let files = Files::default().add("/config", "User demo\nIdentityFile ~/key");
    let config = SshConfig::builder()
        .file_source(files.clone())
        .from_path("/config")?;
    let error = config
        .query("box")
        .isolated()
        .expand_paths()
        .resolve()
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::MissingContext);
    let config = SshConfig::builder()
        .local(Local {
            home: Some("/custom".into()),
            ..Default::default()
        })
        .file_source(files)
        .from_path("/config")?;
    let options = config.query("box").isolated().expand_paths().resolve()?;
    assert_eq!(options.identity_files, ["/custom/key"]);
    Ok(())
}

#[test]
fn aliases_decode_only_static_include_paths() -> Result<()> {
    let files = Files::default().add("/dir/100%-$x", "Host included");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .parse("Match ALL\n Include /dir/100%%-$x\nHost root")?;

    let aliases = config.aliases()?;
    assert!(aliases.complete);
    assert_eq!(aliases.names, ["included", "root"]);
    assert_eq!(
        *files.calls.lock().unwrap(),
        [PathBuf::from("/dir/100%-$x"), PathBuf::from("/dir/100%-$x")]
    );
    for path in ["/dir/%%%h", "/dir/${HOME}", "/dir/%"] {
        let files = Files::default();
        let config = SshConfig::builder()
            .isolated()
            .file_source(files.clone())
            .parse(&format!("Include {path}\nHost root"))?;

        let aliases = config.aliases()?;
        assert!(!aliases.complete);
        assert_eq!(aliases.names, ["root"]);
        assert!(files.calls.lock().unwrap().is_empty());
    }
    Ok(())
}

#[test]
fn explicit_and_default_roots() -> Result<()> {
    let files = Files::default()
        .add("/u/.ssh/config", "Include child\n")
        .add("/u/.ssh/child", "Port 2200")
        .add("/etc/ssh/ssh_config", "Include child\n")
        .add("/etc/ssh/child", "Port 3300\nUser system")
        .add("/outside/none", "Include child\nInclude ~/extra")
        .add("/u/extra", "User explicit");
    let builder = || SshConfig::builder().isolated().file_source(files.clone());
    assert!(builder().load()?.documents().is_empty());
    let configured = || {
        builder()
            .local(Local {
                home: Some("/u".into()),
                ..Default::default()
            })
            .paths(Paths {
                system_dir: Some("/etc/ssh".into()),
                ..Default::default()
            })
    };
    let both_roots = |home: &str, user: &str| {
        builder()
            .local(Local {
                home: Some(home.into()),
                ..Default::default()
            })
            .paths(Paths {
                user: Some(user.into()),
                system: Some("/etc/ssh/ssh_config".into()),
                system_dir: Some("/etc/ssh".into()),
                ..Default::default()
            })
    };
    assert!(configured().load()?.documents().is_empty());
    assert!(files.calls.lock().unwrap().is_empty());
    let config = configured().from_path("NoNe")?;
    assert!(config.documents().is_empty());
    assert!(files.calls.lock().unwrap().is_empty());
    let config = configured().from_path("/outside/none")?;
    let options = config.query("a").expand_paths().resolve()?;
    assert_eq!(options.user, "explicit");
    assert_eq!(options.port, 2200);
    let config = both_roots("/u", "/u/.ssh/config").load()?;
    assert_eq!(config.documents().len(), 2);
    let host = config.resolve("a")?;
    assert_eq!(host.user, "system");
    assert_eq!(host.port, 2200);
    let config = both_roots("/absent", "/absent/.ssh/config").load()?;
    assert_eq!(config.resolve("a")?.port, 3300);
    let config = both_roots("/u", "/outside/none").load()?;
    assert_eq!(config.documents().len(), 2);
    assert_eq!(config.resolve("a")?.user, "explicit");
    assert_eq!(
        builder().from_path("/missing").unwrap_err().kind,
        ErrorKind::Io
    );
    Ok(())
}

#[test]
fn repeated_includes_and_overrides() -> Result<()> {
    let files = Files::default()
        .add("/part", "Host *\n  Include /nested\nHost other\n  Port 42")
        .add("/nested", "Host *\n  User included");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .local(Local {
            user: Some("local".into()),
            ..Default::default()
        })
        .parse(
            "Include /missing\nHost other\n Include /part\nHost target\n Include /part\n Port 2201",
        )?;

    assert_eq!(
        config.query("target").port(0).resolve().unwrap_err().kind,
        ErrorKind::InvalidPort
    );
    assert!(files.calls.lock().unwrap().is_empty());

    let (host, trace) = config.query("neither").resolve_with_trace()?;
    assert_eq!(host.user, "local");
    assert_eq!(trace.user, Origin::Default);
    let (custom, trace) = config
        .query("target")
        .port(2222)
        .user("custom")
        .resolve_with_trace()?;
    assert_eq!(custom.user, "custom");
    assert_eq!(trace.port, Origin::CommandLine);
    assert_eq!(trace.user, Origin::CommandLine);
    let (host, trace) = config.query("target").resolve_with_trace()?;
    assert_eq!(host.user, "included");
    assert_eq!(host.port, 2201);
    assert!(matches!(trace.user, Origin::File(location) if location.path == Path::new("/nested")));
    Ok(())
}

#[test]
fn included_errors_and_ordered_masks() -> Result<()> {
    let files = Files::default()
        .add("/one", "Include /two")
        .add("/two", "ExampleOption yes\nIgnoreUnknown UseKeychain");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .parse("Host other\n Include /one\nIgnoreUnknown ExampleOption")?;

    let error = config.resolve("a").unwrap_err();
    assert_eq!(error.kind, ErrorKind::UnknownKeyword);
    assert_eq!(error.location.unwrap().path, Path::new("/two"));
    assert_eq!(error.include_chain.len(), 2);
    assert_eq!(error.include_chain[0].line, 2);
    assert_eq!(error.include_chain[1].path, Path::new("/one"));
    let config = SshConfig::builder()
        .isolated()
        .file_source(files)
        .parse("IgnoreUnknown EXAMPLE*,usekeychain\nInclude /one\nUseKeychain yes")?;

    config.resolve("a")?;
    let config = SshConfig::builder()
        .isolated()
        .file_source(Files::default().add("/mask", "IgnoreUnknown UseKeychain"))
        .parse("Include /mask\nUseKeychain yes")?;

    config.resolve("a")?;
    assert_eq!(
        SshConfig::parse("UseKeychain yes\nIgnoreUnknown UseKeychain")?
            .resolve("a")
            .unwrap_err()
            .kind,
        ErrorKind::Unsupported
    );
    Ok(())
}

#[test]
fn include_depth_boundary() -> Result<()> {
    let mut files = Files::default();
    for i in 1..16 {
        files = files.add(&format!("/{i}"), &format!("Include /{}", i + 1));
    }
    let allowed = SshConfig::builder()
        .isolated()
        .file_source(files.clone().add("/16", "Port 2216"))
        .parse("Include /1")?;

    assert_eq!(allowed.resolve("a")?.port, 2216);
    let recursive = SshConfig::builder()
        .isolated()
        .file_source(files.add("/16", "Include /1"))
        .parse("Include /1")?;
    let error = recursive.resolve("a").unwrap_err();
    assert_eq!(error.kind, ErrorKind::IncludeDepth);
    assert_eq!(error.include_chain.len(), 16);
    assert_eq!(error.location.unwrap().path, Path::new("/16"));
    assert_eq!(
        recursive.aliases().unwrap_err().kind,
        ErrorKind::IncludeDepth
    );
    Ok(())
}

#[test]
fn final_pass_uses_effective_name_and_retains_first_values() -> Result<()> {
    let config = SshConfig::builder().isolated().parse(
        "Host Alias\n HostName SERVER.Example\n User first\nHost server.example\n Port 2202\n User second\nMatch final originalhost Alias\n IdentityFile key",
    )?;
    let (host, trace) = config.query("Alias").resolve_with_trace()?;
    assert_eq!(host.original_host, "Alias");
    assert_eq!(host.hostname, "server.example");
    assert_eq!(host.user, "first");
    assert_eq!(host.port, 2202);
    assert_eq!(host.identity_files, ["key"]);
    assert!(matches!(trace.port, Origin::File(location) if location.line == 5));
    assert!(matches!(trace.user, Origin::File(location) if location.line == 3));
    assert_eq!(config.resolve("alias")?.hostname, "alias");
    Ok(())
}

#[test]
fn canonicalization_uses_only_supplied_resolver() -> Result<()> {
    let config = SshConfig::builder().isolated().parse(
        "CanonicalizeHostname yes\nCanonicalDomains example.test\nHost build.example.test\n Port 2223",
    )?;
    let error = config.query("Build").resolve().unwrap_err();
    assert_eq!(error.kind, ErrorKind::MissingContext);
    assert_eq!(error.location.unwrap().line, 1);
    let config = SshConfig::builder()
        .isolated()
        .resolver(|name| {
            assert_eq!(name, "build.example.test.");
            Some(name.to_owned())
        })
        .parse(&config.documents()[0].text)?;

    let host = config.query("Build").resolve()?;
    assert_eq!(host.hostname, "build.example.test");
    assert_eq!(host.port, 2223);
    Ok(())
}

#[test]
fn dynamic_includes_and_nested_expansion_errors() -> Result<()> {
    let files = Files::default().add("/test/alias", "Host *\n HostName %Q");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .env("BASE", "/test")
        .parse("Include ${BASE}/%h")?;
    assert!(!config.aliases()?.complete);
    assert!(files.calls.lock().unwrap().is_empty());

    let error = config.query("alias").resolve().unwrap_err();
    assert_eq!(error.kind, ErrorKind::Expansion);
    let location = error.location.unwrap();
    assert_eq!(location.path, Path::new("/test/alias"));
    assert_eq!(location.line, 2);
    assert_eq!(error.include_chain.len(), 1);
    Ok(())
}

#[test]
fn configured_user_and_environment_expand_after_resolution() -> Result<()> {
    let config = SshConfig::builder().isolated().local(Local {user:Some("local".into()),..Default::default()}).env("ROLE", "build").parse(
        "Host Alias\n HostName server.example\n Port 2222\n User %u-%n-%h-%p-${ROLE}\n SetEnv REMOTE=%r INFO=%h=%p VAR=${ROLE} EMPTY=\n ProxyCommand echo %r\n",
    )?;

    let (host, trace) = config.query("Alias").resolve_with_trace()?;
    assert_eq!(host.user, "local-Alias-server.example-2222-build");
    assert_eq!(host.values("user"), ["%u-%n-%h-%p-${ROLE}"]);
    assert_eq!(
        host.session.set_env,
        [
            "REMOTE=local-Alias-server.example-2222-build",
            "INFO=server.example=2222",
            "VAR=build",
            "EMPTY="
        ]
    );
    assert_eq!(host.proxy, Some(Proxy::Command("echo %r".into())));
    assert!(matches!(trace.user, Origin::File(location) if location.line == 4));
    let (host, trace) = config.query("Alias").user("%r").resolve_with_trace()?;
    assert_eq!(host.user, "%r");
    assert_eq!(host.session.set_env[0], "REMOTE=%r");
    assert_eq!(trace.user, Origin::CommandLine);
    Ok(())
}

#[test]
fn final_expansion_error_locations() -> Result<()> {
    for (directive, kind) in [
        ("User %r", ErrorKind::Expansion),
        ("SetEnv OK=a BAD=%Q", ErrorKind::Expansion),
        ("User ${BAD}", ErrorKind::InvalidValue),
    ] {
        let files = Files::default()
            .add("/one", "Include /two")
            .add("/two", &format!("Host *\n    {directive}\n"));
        let config = SshConfig::builder()
            .isolated()
            .file_source(files)
            .env("BAD", "name -x")
            .parse("Include /one")?;

        let error = config.query("a").resolve().unwrap_err();
        assert_eq!(error.kind, kind, "{directive}");
        assert_eq!(error.include_chain.len(), 2);
        assert_eq!(error.include_chain[1].path, Path::new("/one"));
        let location = error.location.unwrap();
        assert_eq!(location.path, Path::new("/two"));
        assert_eq!(location.line, 2);
        assert_eq!(location.column, 5);
        assert_eq!(location.span, 11..11 + directive.len());
    }
    Ok(())
}

#[test]
fn argument_validation_precedes_includes() -> Result<()> {
    let files = Files::default();
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .parse("Include /child")?;
    for host in ["", "-host", "two words", "bad,alias", "bad;host"] {
        assert_eq!(
            config.resolve(host).unwrap_err().kind,
            ErrorKind::InvalidValue
        );
    }
    for user in ["", "-user", "name -option", "name\n", "$value", "bad;user"] {
        assert_eq!(
            config.query("host").user(user).resolve().unwrap_err().kind,
            ErrorKind::InvalidValue
        );
    }
    assert!(files.calls.lock().unwrap().is_empty());
    let config = SshConfig::parse("User \"a -literal name\"")?;
    assert_eq!(config.resolve("host")?.user, "a -literal name");

    let config = SshConfig::builder().isolated().parse("Port 2200")?;
    assert!(config.resolve("a")?.user.is_empty());
    let config = SshConfig::builder()
        .isolated()
        .parse("Match localuser *\n User other")?;
    assert_eq!(
        config.query("a").resolve().unwrap_err().kind,
        ErrorKind::MissingContext
    );
    Ok(())
}

#[test]
fn named_home_and_non_recursive_globs() -> Result<()> {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::create_dir_all(root.join("one/two")).unwrap();
    std::fs::write(root.join("one/host.conf"), "Host visible\n Port 2222").unwrap();
    std::fs::write(root.join("one/two/host.conf"), "Host hidden").unwrap();
    std::fs::write(root.join("one/.hidden.conf"), "").unwrap();
    std::fs::write(root.join("one/hôte.txt"), "").unwrap();
    let glob = |pattern: &str| LocalFiles.glob(&root.join(pattern)).unwrap();
    assert_eq!(glob("one/*.conf"), [root.join("one/host.conf")]);
    assert_eq!(glob("one/**?.conf"), [root.join("one/host.conf")]);
    assert_eq!(glob("one/h***[so]t.conf"), [root.join("one/host.conf")]);
    assert_eq!(glob("one/[!a-g]*.conf"), [root.join("one/host.conf")]);
    assert!(glob("one/[!a-z]*.conf").is_empty());
    assert!(LocalFiles.glob(&root.join("one/[abc")).is_err());
    assert_eq!(glob("one/.*.conf"), [root.join("one/.hidden.conf")]);
    assert_eq!(glob("[op]ne/[gh]?te.txt"), [root.join("one/hôte.txt")]);
    #[cfg(unix)]
    {
        let dir = root.join("team#1");
        std::fs::create_dir(&dir).unwrap();
        for (name, alias) in [
            ("team#1.conf", "hash"),
            ("one*.conf", "star"),
            ("oneA.conf", "sibling"),
            ("a?.conf", "question"),
            ("a[.conf", "bracket"),
            (r"back\slash.conf", "slash"),
            (".hidden", "dot"),
        ] {
            std::fs::write(dir.join(name), format!("Host {alias}\n Port 2224")).unwrap();
        }
        assert_eq!(glob(r"team\#1/one\**.conf"), [dir.join("one*.conf")]);
        assert_eq!(glob(r"team\#1/one*.conf").len(), 2);
        assert_eq!(glob(r"team*/o*\*.conf"), [dir.join("one*.conf")]);
        assert_eq!(glob(r"team*/a*\[.conf"), [dir.join("a[.conf")]);
        assert_eq!(glob(r"team\#1/\.*"), [dir.join(".hidden")]);
        let config = SshConfig::builder()
            .isolated()
            .paths(Paths { user_dir: Some(root.to_owned()), ..Default::default() })
            .file_source(LocalFiles)
            .parse(r"Include team\#1/team\#1.conf team\#1/one\*.conf team\#1/a\?.conf team\#1/a\[.conf team\#1/back\\\\slash.conf team\#1/\.hidden")?;
        assert_eq!(
            config.aliases()?.names,
            ["hash", "star", "question", "bracket", "slash", "dot"]
        );
        assert_eq!(config.resolve("star")?.port, 2224);
    }
    let config = SshConfig::builder()
        .isolated()
        .file_source(LocalFiles)
        .parse("Include ~other/missing ~other/**/host.conf")?;

    assert!(!config.aliases()?.complete);
    assert_eq!(
        config.resolve("visible").unwrap_err().kind,
        ErrorKind::MissingContext
    );
    let config = SshConfig::builder()
        .isolated()
        .file_source(LocalFiles)
        .local(Local {
            named_homes: [("other".into(), root.to_path_buf())].into(),
            ..Default::default()
        })
        .parse(&config.documents()[0].text)?;

    let aliases = config.aliases()?;
    assert!(aliases.complete);
    assert_eq!(aliases.names, ["visible"]);
    assert_eq!(config.resolve("visible")?.port, 2222);

    for (name, port) in [("a", 2201), ("a-", 2202)] {
        let dir = root.join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("file.conf"), format!("Port {port}\n")).unwrap();
    }
    let config = SshConfig::builder()
        .isolated()
        .paths(Paths {
            user_dir: Some(root.to_path_buf()),
            ..Default::default()
        })
        .file_source(LocalFiles)
        .parse("Include a*/file.conf")?;

    assert_eq!(config.resolve("example")?.port, 2202);
    Ok(())
}

#[test]
fn repeated_active_includes_never_read_keys() -> Result<()> {
    let files = Files::default()
        .add(
            "/one",
            "SendEnv LANG\n IdentityFile /id_%h\n CertificateFile /cert_%r",
        )
        .add("/two", "IdentityFile /id_%h\nCertificateFile /cert_%r");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files.clone())
        .parse("Include /one /one /two")?;

    let host = config.resolve("alias")?;
    assert_eq!(host.session.send_env, ["LANG", "LANG"]);
    assert_eq!(host.identity_files, ["/id_%h"]);
    assert_eq!(host.certificate_files, ["/cert_%r"]);
    assert_eq!(
        *files.calls.lock().unwrap(),
        ["/one", "/one", "/one", "/one", "/two", "/two"].map(PathBuf::from)
    );
    Ok(())
}

#[test]
fn canonicalization_flags_and_host_patterns() -> Result<()> {
    for mode in ["YES", "true", "ALWAYS"] {
        let config = SshConfig::builder().isolated().parse(&format!(
            "CanonicalizeHostname {mode}\nHost !other\n Port 99\nHost !test* !server\n Port 100\nHost Alias\n HostName Real\nHost real\n Port 2222"
        ))?;
        assert_eq!(config.resolve("Alias")?.port, 2222);
        assert_eq!(config.query("alias").resolve()?.port, 22);
    }
    Ok(())
}

#[test]
fn final_paths_and_commands_preserve_templates() -> Result<()> {
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            home: Some("/home/test".into()),
            ..Default::default()
        })
        .env("AGENT", "local")
        .parse(
            r#"Host Alias
    HostName server
    User %n-user
    Port 2200
    ControlPath "~/socket dir/%r-%p"
    IdentityAgent ~/agents/${AGENT}
    ForwardAgent ~/forward/%h
    RemoteCommand echo %h ${AGENT}
    VersionAddendum build-%n-${AGENT}
    UserKnownHostsFile "~/hosts dir/%h" ${AGENT}/%r
    GlobalKnownHostsFile ~/global/%h
    RevokedHostKeys ~/revoked/%h
    IdentityFile ~/id_%h
    CertificateFile ~/cert_%h
    ProxyCommand echo %h
"#,
        )?;

    let host = config.resolve("Alias")?;
    assert_eq!(
        host.connection.control_path.as_deref(),
        Some("/home/test/socket dir/Alias-user-2200")
    );
    assert_eq!(
        host.auth.identity_agent.as_deref(),
        Some("/home/test/agents/local")
    );
    assert_eq!(
        host.forwarding.forward_agent_socket.as_deref(),
        Some("/home/test/forward/server")
    );
    assert_eq!(
        host.session.remote_command.as_deref(),
        Some("echo server ${AGENT}")
    );
    assert_eq!(
        host.connection.version_addendum.as_deref(),
        Some("build-Alias-local")
    );
    assert_eq!(
        host.host_key.user_known_hosts_files,
        ["/home/test/hosts dir/server", "local/Alias-user"]
    );
    assert_eq!(host.host_key.global_known_hosts_files, ["~/global/%h"]);
    assert_eq!(
        host.host_key.revoked_host_keys,
        ["/home/test/revoked/server"]
    );
    assert_eq!(host.identity_files, ["~/id_%h"]);
    assert_eq!(host.certificate_files, ["~/cert_%h"]);
    assert_eq!(host.proxy, Some(Proxy::Command("echo %h".into())));
    assert_eq!(host.values("controlpath"), ["~/socket dir/%r-%p"]);
    assert_eq!(
        host.values("userknownhostsfile"),
        ["~/hosts dir/%h", "${AGENT}/%r"]
    );
    assert_eq!(host.values("remotecommand"), ["echo %h ${AGENT}"]);
    Ok(())
}

#[test]
fn implicit_known_hosts_are_optional_without_home() -> Result<()> {
    let config = SshConfig::builder()
        .isolated()
        .parse("Port 2200\nIdentityAgent none")?;

    let host = config.resolve("a")?;
    assert_eq!(
        host.host_key.user_known_hosts_files,
        ["~/.ssh/known_hosts", "~/.ssh/known_hosts2"]
    );
    assert_eq!(host.auth.identity_agent.as_deref(), Some("none"));
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            home: Some("/local".into()),
            ..Default::default()
        })
        .parse(&config.documents()[0].text)?;
    let host = config.resolve("a")?;
    assert_eq!(
        host.host_key.user_known_hosts_files,
        ["/local/.ssh/known_hosts", "/local/.ssh/known_hosts2"]
    );
    assert!(host.values("userknownhostsfile").is_empty());
    Ok(())
}

#[test]
fn forward_environment_precedes_validation_and_socket_expansion() -> Result<()> {
    let config = SshConfig::builder().isolated().env("SOCKET", "/dir with space/${NESTED}-%n").env("PORT", "1080").parse(
        "LocalForward ${SOCKET} /out/%h\nRemoteForward 9000 ${SOCKET}\nDynamicForward ${PORT}\nLocalForward %h:2222 %n:80",
    )?;

    let host = config.resolve("Alias")?;
    assert_eq!(
        host.forwarding.local_forwards[0].listen,
        "/dir with space/${NESTED}-Alias"
    );
    assert_eq!(
        host.forwarding.local_forwards[0].destination.as_deref(),
        Some("/out/alias")
    );
    assert_eq!(
        host.forwarding.remote_forwards[0].destination.as_deref(),
        Some("/dir with space/${NESTED}-Alias")
    );
    assert_eq!(host.forwarding.local_forwards[1].listen, "1080");
    assert_eq!(host.forwarding.local_forwards[2].listen, "%h:2222");
    assert_eq!(
        host.forwarding.local_forwards[2].destination.as_deref(),
        Some("%n:80")
    );
    assert_eq!(
        host.values("localforward")[0],
        "/dir with space/${NESTED}-%n /out/%h"
    );
    assert_eq!(host.values("dynamicforward"), ["1080"]);
    Ok(())
}

#[test]
fn nested_final_errors_retain_the_selected_directive() -> Result<()> {
    for (directive, kind) in [
        ("UserKnownHostsFile ~/file", ErrorKind::MissingContext),
        ("RemoteCommand echo %Q", ErrorKind::Expansion),
        ("ControlPath ${MISSING}", ErrorKind::MissingContext),
        ("LocalForward ${MISSING} host:80", ErrorKind::MissingContext),
        ("LocalForward /tmp/%Q host:80", ErrorKind::Expansion),
        ("RemoteForward 1200 /tmp/%Q", ErrorKind::Expansion),
        ("ProxyJump alias", ErrorKind::InvalidValue),
    ] {
        let files = Files::default()
            .add("/outer", "Include /inner")
            .add("/inner", &format!("Host alias\n  {directive}"));
        let config = SshConfig::builder()
            .isolated()
            .file_source(files)
            .parse(concat!(
                "DynamicForward 1080\n",
                "LocalForward /tmp/%h host:80\n",
                "LocalForward /tmp/%h host:80\n",
                "Include /outer",
            ))?;

        let error = config.query("alias").resolve().unwrap_err();
        assert_eq!(error.kind, kind, "{directive}: {error}");
        assert_eq!(error.include_chain.len(), 2, "{directive}");
        assert_eq!(error.include_chain[0].line, 4);
        assert_eq!(error.include_chain[1].path, Path::new("/outer"));
        let location = error.location.unwrap();
        assert_eq!(location.path, Path::new("/inner"));
        assert_eq!(location.line, 2);
        assert_eq!(location.span, 13..13 + directive.len());
    }
    Ok(())
}

#[test]
fn final_pass_cannot_replace_frozen_hostname_settings() -> Result<()> {
    let config = SshConfig::builder().isolated().parse(
        "Match final\n HostName replacement\n CanonicalizeHostname yes\n CanonicalizeMaxDots 3\n CanonicalizeFallbackLocal no\n Port 2222",
    )?;
    let host = config.resolve("Alias")?;
    assert_eq!(host.hostname, "alias");
    assert_eq!(host.port, 2222);
    for key in [
        "hostname",
        "canonicalizehostname",
        "canonicalizemaxdots",
        "canonicalizefallbacklocal",
    ] {
        assert!(host.values(key).is_empty(), "{key}");
    }
    Ok(())
}

#[test]
fn selected_hostname_errors_precede_match_and_include() -> Result<()> {
    for next in ["Match host *", "Include /a"] {
        let files = Files::default()
            .add("/outer", "Include /inner")
            .add("/inner", &format!("Host alias\n  HostName %Q\n{next}"));
        let config = SshConfig::builder()
            .isolated()
            .file_source(files)
            .parse("Include /outer")?;
        let error = config.query("alias").resolve().unwrap_err();
        assert_eq!(error.kind, ErrorKind::Expansion);
        let location = error.location.unwrap();
        assert_eq!(location.path, Path::new("/inner"));
        assert_eq!(location.line, 2);
        assert_eq!(error.include_chain.len(), 2);
        assert_eq!(error.include_chain[1].path, Path::new("/outer"));
    }
    let config = SshConfig::parse("HostName selected\nHostName %Q\nMatch host *")?;
    assert_eq!(config.resolve("alias")?.hostname, "selected");
    Ok(())
}

#[test]
fn direct_cname_lookup_error_points_to_included_rule() -> Result<()> {
    let files = Files::default().add("/rules", "Host *\n CanonicalizePermittedCNAMEs *");
    let config = SshConfig::builder()
        .isolated()
        .file_source(files)
        .parse("HostName target\nInclude /rules")?;

    let error = config.query("alias").resolve().unwrap_err();
    assert_eq!(error.kind, ErrorKind::MissingContext);
    let location = error.location.unwrap();
    assert_eq!(location.path, Path::new("/rules"));
    assert_eq!(location.line, 2);
    assert_eq!(error.include_chain.len(), 1);
    assert_eq!(error.include_chain[0].line, 2);
    Ok(())
}
