use ssh_config::{
    ErrorKind, SessionType, SshConfig,
    source::{Local, Paths},
};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn match_criteria_and_final_pass() -> ssh_config::Result<()> {
    let builder = SshConfig::builder().isolated().local(Local {
        user: Some("local".into()),
        version: Some("OpenSSH_10.6p1".into()),
        networks: Some(vec!["2001:db8::2".parse().unwrap()]),
        ..Default::default()
    });
    let config = builder.parse(
        "HostName %h.Example
Tag dev
Host ignored
Match HoSt=BOX.* OriginalHost Box USER=demo LocalUser local \
            !Version=Other* TaGged=dev Command=echo* \
            SessionType exec LocalNetwork 10.0.0.0/8,2001:db8::/32
 Port 2022
Match FiNal ALL
 IdentityFile final
Match Canonical host box.example
 CertificateFile canonical
",
    )?;
    let host = config
        .query("Box")
        .command("echo hi")
        .session(SessionType::Exec)
        .user("demo")
        .resolve()?;
    assert_eq!(host.port, 2022);
    assert_eq!(host.hostname, "box.example");
    assert_eq!(host.identity_files, ["final"]);
    assert_eq!(host.certificate_files, ["canonical"]);

    let text = "Match version OpenSSH_10.6p1
 Port 2201
Match !version OpenSSH_10.6p1
 Port 2202";
    assert_eq!(SshConfig::parse(text)?.resolve("box")?.port, 2201);
    let custom = SshConfig::builder()
        .local(Local {
            version: Some("Other_1".into()),
            ..Default::default()
        })
        .parse(text)?;
    assert_eq!(custom.resolve("box")?.port, 2202);
    Ok(())
}

#[test]
fn localnetwork_address_selection() -> ssh_config::Result<()> {
    let padded = format!("192.0.2.1,::/{:046}", 0);
    for (address, pattern, expected) in [
        ("2001:db8::1", padded.as_str(), true),
        ("192.0.2.1", "192.0.2.0/024", true),
        ("192.0.2.1", "192.0.2.1", true),
        ("192.0.2.2", "192.0.2.1", false),
        ("2001:db8::1", "2001:db8::1", true),
        ("2001:db8::2", "2001:db8::1", false),
        ("192.0.2.1", "0.0.0.0/0", true),
        ("192.0.2.1", "::/0", false),
        ("2001:db8::1", "::/0", true),
        ("2001:db8::1", "0.0.0.0/0", false),
        ("192.0.2.1", "::1,192.0.2.0/24", true),
    ] {
        let config = SshConfig::builder()
            .isolated()
            .local(Local {
                networks: Some(vec![address.parse().unwrap()]),
                ..Default::default()
            })
            .parse(&format!(
                "User demo\nMatch localnetwork={pattern}\n Port 2200"
            ))?;
        assert_eq!(
            config.resolve("box")?.port == 2200,
            expected,
            "{address} in {pattern}"
        );
    }
    Ok(())
}

#[test]
fn absent_context_survives_negation() -> ssh_config::Result<()> {
    for criterion in [
        "version *",
        "localnetwork 10.0.0.0/8",
        "exec test",
        "localuser *",
        "command *",
        "tagged *",
        "sessiontype shell",
    ] {
        let config = SshConfig::builder()
            .isolated()
            .parse(&format!("User demo\nMatch !{criterion}\n Port 2200"))?;
        assert_eq!(
            config.query("box").resolve().unwrap_err().kind,
            ErrorKind::MissingContext,
            "{criterion}"
        );
    }
    Ok(())
}

#[test]
fn callbacks_only_run_on_demand() -> ssh_config::Result<()> {
    let runs = Arc::new(AtomicUsize::new(0));
    let lookups = Arc::new(AtomicUsize::new(0));
    let builder = SshConfig::builder()
        .isolated()
        .exec_predicate({
            let runs = Arc::clone(&runs);
            move |cmd| {
                assert_eq!(cmd, "check box demo 2200");
                runs.fetch_add(1, Ordering::Relaxed);
                true
            }
        })
        .resolver({
            let lookups = Arc::clone(&lookups);
            move |name| {
                lookups.fetch_add(1, Ordering::Relaxed);
                match name {
                    "box.first." => None,
                    "box.second." => Some("destination.example.".into()),
                    _ => panic!("unexpected lookup {name}"),
                }
            }
        });
    let config = builder.parse(
        "Host box
 CanonicalizeHostname yes
 CanonicalDomains first second
 CanonicalizePermittedCNAMEs *.second:*.example
Match host ignored localnetwork 0.0.0.0/0 exec skip
 User ignored
Match !final exec \"check %h %r %p\"
 IdentityFile first
Host destination.example
 CertificateFile second",
    )?;
    let aliases = config.aliases()?;
    assert_eq!(aliases.names, ["box", "destination.example"]);
    assert!(!aliases.complete);
    assert_eq!(runs.load(Ordering::Relaxed), 0);
    assert_eq!(lookups.load(Ordering::Relaxed), 0);
    let query = config.query("box").user("demo").port(2200).expand_paths();
    assert_eq!(runs.load(Ordering::Relaxed), 0);
    assert_eq!(lookups.load(Ordering::Relaxed), 0);
    let host = query.resolve()?;
    assert_eq!(host.hostname, "destination.example");
    assert_eq!(host.identity_files, ["first"]);
    assert_eq!(host.certificate_files, ["second"]);
    assert_eq!(runs.load(Ordering::Relaxed), 1);
    assert_eq!(lookups.load(Ordering::Relaxed), 2);
    Ok(())
}

#[test]
fn proxy_dot_limit_and_fallback() -> ssh_config::Result<()> {
    for (setting, host, success) in [
        ("yes\nProxyJump jump", "box", true),
        ("always\nProxyJump jump", "box", false),
        ("yes", "a.b.c", true),
        ("yes", "box", false),
    ] {
        let builder = SshConfig::builder().isolated().resolver(|name| {
            assert_eq!(name, "box.example.");
            None
        });
        let config = builder.parse(&format!(
            "User demo\nCanonicalizeHostname {setting}\nCanonicalDomains example\nCanonicalizeFallbackLocal no"
        ))?;
        assert_eq!(config.query(host).resolve().is_ok(), success);
    }
    Ok(())
}

#[test]
fn match_syntax_is_checked_before_callbacks() {
    let too_long = format!("::/{:047}", 0);
    for item in ["192.0.2.0/+24", too_long.as_str(), ""] {
        let error = SshConfig::builder()
            .isolated()
            .resolver(|_| panic!("invalid Match triggered DNS"))
            .exec_predicate(|_| panic!("invalid Match executed"))
            .parse(&format!(
                "User demo\nMatch exec test localnetwork 0.0.0.0/0,{item}"
            ))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidValue);
        assert_eq!(
            error.message,
            format!("invalid Match localnetwork CIDR {item}")
        );
        let location = error.location.unwrap();
        assert_eq!(location.path, PathBuf::from("<memory>"));
        assert_eq!(location.line, 2);
    }
    for (tail, kind) in [
        ("localnetwork 10.1.0.1/8", ErrorKind::InvalidValue),
        ("localnetwork ::1/64", ErrorKind::InvalidValue),
        ("localnetwork 0.0.0.0/33", ErrorKind::InvalidValue),
        ("localnetwork ::/129", ErrorKind::InvalidValue),
        ("localnetwork 0.0.0.0/0,invalid", ErrorKind::InvalidValue),
        ("sessiontype=exec", ErrorKind::Unsupported),
        ("host", ErrorKind::MissingArgument),
        ("unknown value", ErrorKind::Unsupported),
        ("all user demo", ErrorKind::Syntax),
    ] {
        let result = SshConfig::builder()
            .isolated()
            .local(Local {
                networks: Some(vec!["192.0.2.1".parse().unwrap()]),
                ..Default::default()
            })
            .exec_predicate(|_| panic!("invalid Match executed"))
            .parse(&format!("Match exec test {tail}"));
        let error = result.unwrap_err();
        assert_eq!(error.kind, kind, "{tail}");
        let location = error.location.unwrap();
        assert_eq!(location.path, PathBuf::from("<memory>"));
        assert_eq!(location.line, 1);
    }
}

#[test]
fn canonicalization_requires_explicit_lookup() -> ssh_config::Result<()> {
    let text = "User demo
CanonicalizeHostname yes
CanonicalDomains example
CanonicalizePermittedCNAMEs *.example:*.trusted";
    let config = SshConfig::builder().isolated().parse(text)?;
    assert_eq!(
        config.query("box").resolve().unwrap_err().kind,
        ErrorKind::MissingContext
    );
    let resolved = SshConfig::builder()
        .isolated()
        .resolver(|_| Some("untrusted.invalid".into()))
        .parse(text)?;
    assert_eq!(resolved.query("box").resolve()?.hostname, "box.example");
    assert_eq!(resolved.query("BOX.").resolve()?.hostname, "box");
    assert_eq!(
        config.query("2001:db8::1").resolve()?.hostname,
        "2001:db8::1"
    );
    Ok(())
}

#[test]
fn user_and_environment_expansion_rules() -> ssh_config::Result<()> {
    let builder = || {
        SshConfig::builder()
            .isolated()
            .local(Local {
                user: Some("local".into()),
                home: Some("/home/local".into()),
                ..Default::default()
            })
            .env("TEAM", "ops")
    };
    let host = builder()
        .parse("HostName target\nUser ${TEAM}-%u-%h-%n-%%")?
        .query("alias")
        .resolve()?;
    assert_eq!(host.user, "ops-local-target-alias-%");
    for token in ["%r", "%C"] {
        assert_eq!(
            builder()
                .parse(&format!("User {token}"))?
                .query("alias")
                .resolve()
                .unwrap_err()
                .kind,
            ErrorKind::Expansion
        );
    }
    let host = builder()
        .parse(
            "User demo
SetEnv TEST=~/${TEAM}=%r
VersionAddendum ~/${TEAM}=%r
ForwardAgent ~/${TEAM}/%r
RevokedHostKeys ~/${TEAM}/%r",
        )?
        .query("alias")
        .resolve()?;
    assert_eq!(host.session.set_env, ["TEST=~/ops=demo"]);
    assert_eq!(
        host.connection.version_addendum.as_deref(),
        Some("~/ops=demo")
    );
    assert_eq!(
        host.forwarding.forward_agent_socket.as_deref(),
        Some("/home/local/ops/demo")
    );
    assert_eq!(host.host_key.revoked_host_keys, ["/home/local/ops/demo"]);
    Ok(())
}

#[test]
fn current_and_resolved_jump_tokens() -> ssh_config::Result<()> {
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            hostname: Some("client.example".into()),
            ..Default::default()
        })
        .exec_predicate(|cmd| {
            assert_eq!(
                cmd,
                "2001:db8::1 target 2222 5a87b3c037080158147e4782949e5bd683dac93d"
            );
            true
        })
        .parse(
            r#"User demo
HostName target
Port 02222
ControlPath "%j %k %p %C"
LocalCommand echo %j
ProxyJump first,ssh://user@[2001:db8::1]:2200
Match exec "%j %k %p %C"
 IdentityFile matched"#,
        )?;
    let host = config.query("alias").expand_paths().resolve()?;
    assert_eq!(host.identity_files, ["matched"]);
    assert_eq!(
        host.connection.control_path.as_deref(),
        Some("2001:db8::1 alias 2222 5a87b3c037080158147e4782949e5bd683dac93d")
    );
    assert_eq!(
        host.session.local_command.as_deref(),
        Some("echo 2001:db8::1")
    );
    let direct = SshConfig::builder()
        .isolated()
        .parse("User demo\nProxyJump none\nHostKeyAlias custom\nIdentityFile %j-%k")?
        .query("alias")
        .expand_paths()
        .resolve()?;
    assert_eq!(direct.identity_files, ["-custom"]);
    Ok(())
}

#[test]
fn session_and_empty_match_values() -> ssh_config::Result<()> {
    for (setting, session, command, expected) in [
        ("default", None, "", "shell"),
        ("default", None, "id", "exec"),
        ("subsystem", None, "id", "subsystem"),
        ("none", None, "", "none"),
        ("none", Some(SessionType::Shell), "id", "shell"),
    ] {
        let config = SshConfig::builder().isolated().parse(&format!(
            "User demo
SessionType {setting}
Match sessiontype {expected} command={command} tagged=
 Port 2200
Match host box all
 IdentityFile selected"
        ))?;
        let query = config.query("box").command(command).tag("");
        let host = match session {
            Some(session) => query.session(session),
            None => query,
        }
        .resolve()?;
        assert_eq!(host.port, 2200, "{expected}");
        assert_eq!(host.identity_files, ["selected"]);
    }
    Ok(())
}

#[test]
fn unresolved_user_and_named_homes() -> ssh_config::Result<()> {
    let builder = || {
        SshConfig::builder().isolated().local(Local {
            home: Some("/local".into()),
            named_homes: [("other".into(), "/users/other".into())].into(),
            hostname: Some("client".into()),
            ..Default::default()
        })
    };
    let config = builder().parse("Port 2200\nIdentityFile ~other/key\nIdentityFile %d/key")?;
    let host = config.query("box").resolve()?;
    assert_eq!(host.remote_user(), None);
    assert_eq!(host.port, 2200);
    assert_eq!(
        builder()
            .parse("IdentityFile ~unknown/key")?
            .query("box")
            .user("demo")
            .expand_paths()
            .resolve()
            .unwrap_err()
            .kind,
        ErrorKind::MissingContext
    );
    let selected = config.query("box").user("demo").expand_paths().resolve()?;
    assert_eq!(selected.remote_user(), Some("demo"));
    assert_eq!(selected.identity_files, ["/users/other/key", "/local/key"]);
    Ok(())
}

#[test]
fn direct_cname_lookup_without_canonicalization() -> ssh_config::Result<()> {
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = || {
        SshConfig::builder().isolated().resolver({
            let calls = Arc::clone(&calls);
            move |host| {
                calls.fetch_add(1, Ordering::Relaxed);
                (host == "box").then(|| "other.example".to_owned())
            }
        })
    };
    let config = builder().parse("CanonicalizePermittedCNAMEs *")?;
    assert_eq!(config.query("box").resolve()?.hostname, "box");
    assert_eq!(
        config.query("missing").resolve().unwrap_err().kind,
        ErrorKind::InvalidValue
    );
    assert_eq!(
        SshConfig::builder()
            .isolated()
            .parse("CanonicalizePermittedCNAMEs *")?
            .query("box")
            .resolve()
            .unwrap_err()
            .kind,
        ErrorKind::MissingContext
    );
    for text in [
        "CanonicalizePermittedCNAMEs none",
        "CanonicalizePermittedCNAMEs *\nProxyJump jump",
    ] {
        builder().parse(text)?.query("box").resolve()?;
    }
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    Ok(())
}

#[test]
fn inactive_include_requests_final_pass() -> ssh_config::Result<()> {
    use std::{
        io,
        path::{Path, PathBuf},
    };
    struct Child;
    impl ssh_config::source::FileSource for Child {
        fn glob(&self, pattern: &Path) -> io::Result<Vec<PathBuf>> {
            Ok(vec![pattern.to_owned()])
        }
        fn read(&self, _: &Path) -> io::Result<String> {
            Ok("Match final\n Port 1234\nMatch exec test\n User ignored".into())
        }
    }
    let config = SshConfig::builder()
        .isolated()
        .exec_predicate(|_| panic!("disabled child executed"))
        .file_source(Child)
        .paths(Paths {
            user_dir: Some("/local".into()),
            ..Default::default()
        })
        .parse("Host other\n Include child\nMatch canonical\n Port 2200")?;
    let host = config.query("box").resolve()?;
    assert_eq!(host.port, 2200);
    assert_eq!(host.remote_user(), None);
    Ok(())
}

#[test]
fn empty_initial_tag_permits_configured_tag() -> ssh_config::Result<()> {
    let config = SshConfig::builder()
        .isolated()
        .parse("Tag dev\nMatch tagged dev\n Port 2222")?;
    for (tag, expected) in [("", 2222), ("prod", 22)] {
        assert_eq!(config.query("box").tag(tag).resolve()?.port, expected);
    }
    Ok(())
}

#[test]
fn skipped_exec_validates_tokens_without_context_or_callbacks() -> ssh_config::Result<()> {
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = || {
        SshConfig::builder().isolated().exec_predicate({
            let calls = Arc::clone(&calls);
            move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                true
            }
        })
    };
    for token in ["%Z", "%"] {
        let result = builder().parse(&format!("Match host other exec \"echo {token}\""));
        let error = result.unwrap_err();
        assert_eq!(error.kind, ErrorKind::Expansion);
        let location = error.location.unwrap();
        assert_eq!(location.path, PathBuf::from("<memory>"));
        assert_eq!(location.line, 1);
    }
    builder()
        .parse("Match host other exec \"echo %%Z %d %C\"")?
        .query("box")
        .resolve()?;
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    Ok(())
}

#[test]
fn expansion_is_typed_and_single_pass() -> ssh_config::Result<()> {
    let builder = || {
        SshConfig::builder()
            .isolated()
            .local(Local {
                home: Some("/home/demo".into()),
                hostname: Some("client.example".into()),
                ..Default::default()
            })
            .env("KEY", "%r")
    };
    let config = builder().parse(
        "HostName box
IdentityFile ~/${KEY}/%h-%n-%p-%r-%%
ControlPath %L-%C
RemoteCommand ${KEY}",
    )?;
    let host = config.query("alias").user("demo").port(2222).resolve()?;
    assert_eq!(host.identity_files[0], "~/${KEY}/%h-%n-%p-%r-%%");
    assert_eq!(
        host.connection.control_path.as_deref(),
        Some("client-4fb315419a7f3c25c44f0d5a1185e8d818b278c3")
    );
    assert_eq!(host.session.remote_command.as_deref(), Some("${KEY}"));
    assert_eq!(
        config
            .query("alias")
            .user("demo")
            .port(2222)
            .expand_paths()
            .resolve()?
            .identity_files,
        ["/home/demo/%r/box-alias-2222-demo-%"]
    );
    for (text, kind) in [
        ("ProxyCommand %d", ErrorKind::Expansion),
        ("IdentityFile ${ABSENT}", ErrorKind::MissingContext),
    ] {
        assert_eq!(
            builder()
                .parse(text)
                .and_then(|config| config.query("alias").user("demo").expand_paths().resolve())
                .unwrap_err()
                .kind,
            kind
        );
    }
    Ok(())
}

#[test]
fn process_environment_is_local_and_overridable() -> ssh_config::Result<()> {
    let (name, value) = ["CARGO_PKG_NAME", "HOME", "PATH"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().map(|value| (name, value)))
        .expect("expected a process environment variable");
    let text = format!("User demo\nSetEnv TEST=${{{name}}}");
    let local = SshConfig::builder().parse(&text)?;
    assert!(local.query("box").resolve()?.session.set_env == [format!("TEST={value}")]);
    let custom = SshConfig::builder().env(name, "${OTHER}").parse(&text)?;
    assert_eq!(
        custom.query("box").resolve()?.session.set_env,
        ["TEST=${OTHER}"]
    );
    let isolated = SshConfig::builder().isolated().parse(&text)?;
    assert_eq!(
        isolated.query("box").resolve().unwrap_err().kind,
        ErrorKind::MissingContext
    );
    Ok(())
}
