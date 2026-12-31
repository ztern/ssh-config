use ssh_config::{Origin, SshConfig, source::Local};

#[test]
fn resolve_macmini() -> Result<(), Box<dyn std::error::Error>> {
    let config = SshConfig::parse(
        r#"
Host *
    Port 2200
    IdentityFile ~/.ssh/id_base

Host macmini
    HostName mini.example.test
    User demo
    Port 2222
    IdentityFile ~/.ssh/id_mac
"#,
    )?;
    let host = config.resolve("macmini")?;
    assert_eq!(host.hostname, "mini.example.test");
    assert_eq!(host.port, 2200);
    assert_eq!(host.user, "demo");
    assert_eq!(host.identity_files, ["~/.ssh/id_base", "~/.ssh/id_mac"]);
    assert_eq!(config.aliases()?.names, ["macmini"]);

    let section = config.host_sections("macmini").next().unwrap();
    assert_eq!(
        section
            .directives
            .iter()
            .find(|d| d.keyword == "port")
            .unwrap()
            .args,
        ["2222"]
    );
    let (custom, custom_trace) = config.query("macmini").port(2300).resolve_with_trace()?;
    assert!(matches!(custom_trace.port, Origin::CommandLine));
    assert_eq!(custom.port, 2300);
    assert_eq!(config.resolve("macmini")?.port, 2200);

    let (_, trace) = config.query("macmini").resolve_with_trace()?;
    let Origin::File(location) = trace.port else {
        panic!("expected a port from the config file");
    };
    assert_eq!(location.line, 3);
    let source = &config.documents()[0].text;
    assert_eq!(&source[location.span], "Port 2200");
    Ok(())
}

#[test]
fn connection_overrides() -> ssh_config::Result<()> {
    use ssh_config::Proxy;
    use std::path::PathBuf;
    let text = r#"
Host box
 HostName box.example.test
 IdentityFile none
 IdentityFile ~/.ssh/%h
 CertificateFile none
 CertificateFile ${KEYS}/%r-cert
 ProxyCommand connect %h %p
 ControlPath /tmp/%%h
"#;
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("demo".into()),
            home: Some("/home/demo".into()),
            ..Default::default()
        })
        .env("KEYS", "/keys")
        .parse(text)?;
    let query = config
        .query("box")
        .user("alice")
        .port(2200)
        .identity_file("${KEYS}/%n")
        .identity_file(PathBuf::from("second"))
        .proxy_jump("%r@jump-%n:2222,ssh://a%25h@gateway");
    let query = query.env("KEYS", "/override");
    let host = query.clone().resolve()?;
    assert_eq!(
        host.identity_files,
        ["${KEYS}/%n", "second", "none", "~/.ssh/%h"]
    );
    assert_eq!(host.certificate_files, ["none", "${KEYS}/%r-cert"]);
    let (connection, trace) = query.expand_paths().resolve_with_trace()?;
    assert_eq!(connection.values("identityfile"), host.identity_files);
    assert_eq!(connection.values("certificatefile"), host.certificate_files);
    assert!(matches!(trace.certificate_files.as_slice(), [Origin::File(loc)] if loc.line == 7));
    assert!(matches!(
        trace.identity_files.as_slice(),
        [Origin::CommandLine, Origin::CommandLine, Origin::File(loc)] if loc.line == 5
    ));

    assert_eq!(
        connection.identity_files,
        [
            "/override/box",
            "second",
            "/home/demo/.ssh/box.example.test"
        ]
    );
    assert_eq!(connection.certificate_files, ["/override/alice-cert"]);
    assert_eq!(
        connection.connection.control_path.as_deref(),
        Some("/tmp/%h")
    );
    let Some(Proxy::Jump(hops)) = connection.proxy else {
        panic!("expected jump chain")
    };
    assert_eq!(hops[0].hostname, "jump-box");
    assert_eq!(hops[0].user.as_deref(), Some("alice"));
    assert_eq!(hops[1].user.as_deref(), Some("a%h"));
    let default = config.query("box").expand_paths().resolve()?;
    assert_eq!(
        default.proxy,
        Some(Proxy::Command("connect box.example.test 22".into()))
    );
    assert_eq!(default.certificate_files, ["/keys/demo-cert"]);
    Ok(())
}

#[test]
fn match_inputs_are_per_query() -> ssh_config::Result<()> {
    use ssh_config::SessionType;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let text = r#"
IdentityFile none
CertificateFile none
Match localnetwork 192.0.2.0/24,2001:db8::/32 tagged build command make sessiontype exec exec "check %h"
 Port 2300
"#;
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("demo".into()),
            networks: Some(vec!["192.0.2.1".parse().unwrap()]),
            ..Default::default()
        })
        .exec_predicate(move |text| {
            counter.fetch_add(1, Ordering::Relaxed);
            text == "check box"
        })
        .parse(text)?;
    let query = config
        .query("box")
        .command("make")
        .session(SessionType::Exec);
    let (connection, trace) = query
        .clone()
        .tag("build")
        .expand_paths()
        .resolve_with_trace()?;
    assert!(matches!(trace.port, Origin::File(loc) if loc.line == 5));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(trace.identity_files.is_empty());
    assert!(trace.certificate_files.is_empty());
    assert_eq!(connection.port, 2300);
    assert!(connection.identity_files.is_empty());
    assert!(connection.certificate_files.is_empty());
    assert_eq!(query.tag("other").resolve()?.port, 22);
    drop(config);
    assert_eq!(Arc::strong_count(&calls), 1);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let lookups = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&lookups);
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("demo".into()),
            ..Default::default()
        })
        .resolver(move |name| {
            counter.fetch_add(1, Ordering::Relaxed);
            Some(name.to_owned())
        })
        .parse("IdentityFile none\nCanonicalizeHostname yes\nCanonicalDomains example.test")?;
    let (connection, _) = config
        .query("box")
        .command("make")
        .expand_paths()
        .resolve_with_trace()?;
    drop(config);
    assert_eq!(Arc::strong_count(&lookups), 1);
    assert_eq!(connection.hostname, "box.example.test");
    assert_eq!(connection.session.session_type, SessionType::Exec);
    assert_eq!(lookups.load(Ordering::Relaxed), 1);
    Ok(())
}

#[test]
fn connection_expansion_errors() -> ssh_config::Result<()> {
    use ssh_config::ErrorKind;
    let config = SshConfig::builder().isolated().parse("IdentityFile none")?;
    assert_eq!(
        config
            .query("box")
            .expand_paths()
            .resolve()
            .unwrap_err()
            .kind,
        ErrorKind::MissingContext
    );
    for directive in [
        "IdentityFile %T",
        "CertificateFile %T",
        "IdentityFile ${MISSING}/key",
        "CertificateFile ${MISSING}/cert",
        "LocalCommand show %T",
        "KnownHostsCommand show %K",
    ] {
        let config = SshConfig::builder()
            .isolated()
            .local(Local {
                user: Some("demo".into()),
                ..Default::default()
            })
            .parse(&format!(
                "IdentityFile first\nCertificateFile first\n{directive}"
            ))?;
        config.resolve("box")?;
        let error = config.query("box").expand_paths().resolve().unwrap_err();
        assert_eq!(error.location.unwrap().line, 3);
    }
    Ok(())
}

#[test]
fn session_selection() -> ssh_config::Result<()> {
    use ssh_config::{ErrorKind, SessionType};
    let text = r#"IdentityFile none
Tag file
Host box
 RemoteCommand run %h
Host other
 SessionType none"#;
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("demo".into()),
            ..Default::default()
        })
        .parse(text)?;
    let configured = config.query("box").tag("").resolve()?;
    assert_eq!(configured.session.tag.as_deref(), Some("file"));
    assert_eq!(configured.session.session_type, SessionType::Exec);
    assert_eq!(
        configured.session.remote_command.as_deref(),
        Some("run box")
    );
    assert_eq!(configured.values("remotecommand"), ["run %h"]);
    let error = config.query("box").command("run").resolve().unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidValue);
    assert_eq!(error.location.unwrap().line, 4);
    let query = config.query("other").command("literal %h");
    assert_eq!(
        query.clone().resolve()?.session.session_type,
        SessionType::None
    );
    let query = query.session(SessionType::Subsystem);
    let resolved = query.clone().resolve()?;
    assert_eq!(resolved.values("sessiontype"), ["subsystem"]);
    assert_eq!(resolved.session.remote_command, None);
    let connection = query.expand_paths().resolve()?;
    assert_eq!(connection.session.session_type, SessionType::Subsystem);
    assert_eq!(
        connection.session.remote_command.as_deref(),
        Some("literal %h")
    );
    Ok(())
}

#[test]
fn agent_selectors_are_explicit_and_single_pass() -> ssh_config::Result<()> {
    let builder = || {
        SshConfig::builder().isolated().local(Local {
            user: Some("demo".into()),
            ..Default::default()
        })
    };
    let config = builder()
        .env("AUTH", "/original")
        .parse("IdentityFile none\nIdentityAgent $AUTH\nForwardAgent $FORWARD")?;
    let query = config
        .query("box")
        .env("AUTH", "/override")
        .env("FORWARD", "/forward");
    let raw = query.clone().resolve()?;
    assert_eq!(raw.auth.identity_agent.as_deref(), Some("$AUTH"));
    assert_eq!(
        raw.forwarding.forward_agent_socket.as_deref(),
        Some("$FORWARD")
    );
    let options = query.expand_paths().resolve()?;
    assert_eq!(options.auth.identity_agent.as_deref(), Some("/override"));
    assert_eq!(
        options.forwarding.forward_agent_socket.as_deref(),
        Some("/forward")
    );
    let defaults = config.query("box").expand_paths().resolve()?;
    assert_eq!(defaults.auth.identity_agent.as_deref(), Some("/original"));
    assert_eq!(defaults.forwarding.forward_agent_socket, None);

    let config = builder()
        .parse("IdentityFile none\nIdentityAgent SSH_AUTH_SOCK\nForwardAgent $SSH_AUTH_SOCK")?;
    let disabled = config.query("box").expand_paths().resolve()?;
    assert_eq!(disabled.auth.identity_agent.as_deref(), Some("none"));
    assert_eq!(disabled.forwarding.forward_agent_socket, None);
    let selected = config
        .query("box")
        .env("SSH_AUTH_SOCK", "/socket")
        .expand_paths()
        .resolve()?;
    assert_eq!(selected.auth.identity_agent.as_deref(), Some("/socket"));
    assert_eq!(
        selected.forwarding.forward_agent_socket.as_deref(),
        Some("/socket")
    );

    let literal = builder()
        .env("FIRST", "$SECOND")
        .env("SECOND", "/nested")
        .parse("IdentityFile none\nIdentityAgent ${FIRST}\nForwardAgent ${FIRST}")?
        .query("box")
        .expand_paths()
        .resolve()?;
    assert_eq!(literal.auth.identity_agent.as_deref(), Some("$SECOND"));
    assert_eq!(
        literal.forwarding.forward_agent_socket.as_deref(),
        Some("$SECOND")
    );
    Ok(())
}

#[test]
fn jump_expansion_preserves_command_inputs_and_loop_origin() -> ssh_config::Result<()> {
    let text = r#"IdentityFile none
ProxyJump first,%r@%h
LocalCommand local %j
KnownHostsCommand known %j"#;
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("demo".into()),
            ..Default::default()
        })
        .parse(text)?;
    let error = config
        .query("box")
        .user("alice")
        .expand_paths()
        .resolve()
        .unwrap_err();
    assert_eq!(error.kind, ssh_config::ErrorKind::InvalidValue);
    assert_eq!(error.location.unwrap().line, 2);
    let options = config
        .query("box")
        .proxy_jump("first,alice@gateway")
        .expand_paths()
        .resolve()?;
    assert_eq!(
        options.session.local_command.as_deref(),
        Some("local gateway")
    );
    assert_eq!(
        options.host_key.known_hosts_command.as_deref(),
        Some("known gateway")
    );
    Ok(())
}
