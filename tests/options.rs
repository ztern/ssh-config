use std::{fs, time::Duration};

use ssh_config::{
    ErrorKind, Origin, Proxy, Result, SessionType, SshConfig,
    options::{Confirmation, StrictHostKeyChecking, TcpKeepAlive},
    source::{Local, LocalFiles, Paths},
};

#[test]
fn overrides_and_final_pass_keep_selected_origins() -> Result<()> {
    let config = SshConfig::parse(concat!(
        "User base\n",
        "Port 2200\n",
        "IdentityFile a\n",
        "CertificateFile cert\n",
        "Match final\n",
        " IdentityFile b\n",
        " CertificateFile cert\n",
        " Port 2300\n",
        " Tag fallback\n",
        " ProxyCommand ignored",
    ))?;
    let (host, trace) = config
        .query("host")
        .user("override")
        .port(2400)
        .resolve_with_trace()?;
    assert_eq!(host.port, 2400);
    assert_eq!(host.user, "override");
    assert_eq!(host.identity_files, ["a", "b"]);
    assert_eq!(host.certificate_files, ["cert"]);
    assert_eq!(trace.user, Origin::CommandLine);
    assert_eq!(trace.port, Origin::CommandLine);
    assert!(
        matches!(&trace.identity_files[..], [Origin::File(a), Origin::File(b)]
            if a.line == 3 && b.line == 6)
    );
    assert_eq!(trace.certificate_files.len(), 1);
    assert_eq!(config.resolve("host")?.port, 2200);
    let (host, trace) = config
        .query("host")
        .identity_file("cli")
        .identity_file("a")
        .identity_file("cli")
        .tag("work")
        .proxy_jump("relay")
        .resolve_with_trace()?;
    assert_eq!(host.identity_files, ["cli", "a", "b"]);
    assert!(matches!(
        trace.identity_files.as_slice(),
        [Origin::CommandLine, Origin::CommandLine, Origin::File(_)]
    ));
    assert_eq!(host.values("tag"), ["work"]);
    assert_eq!(host.session.tag.as_deref(), Some("work"));
    assert_eq!(host.session.session_type, SessionType::Shell);
    for (value, kind) in [
        ("none", SessionType::None),
        ("subsystem", SessionType::Subsystem),
        ("default", SessionType::Shell),
    ] {
        let config = SshConfig::parse(&format!("Tag file\nSessionType {value}"))?;
        let host = config.resolve("host")?;
        assert_eq!(host.session.tag.as_deref(), Some("file"));
        assert_eq!(host.session.session_type, kind);
    }
    assert_eq!(host.values("proxyjump"), ["relay"]);
    assert!(matches!(&host.proxy, Some(Proxy::Jump(hops)) if hops[0].hostname == "relay"));
    assert!(host.values("proxycommand").is_empty());
    for error in [
        config
            .query("host")
            .identity_file("")
            .resolve()
            .unwrap_err(),
        config
            .query("host")
            .proxy_jump("host:2200")
            .resolve()
            .unwrap_err(),
    ] {
        assert_eq!(error.kind, ErrorKind::InvalidValue);
        assert!(error.location.is_none());
    }
    Ok(())
}

#[test]
fn user_and_system_keys_are_distinct_across_passes()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let user = root.path().join("user");
    let system = root.path().join("system");
    fs::create_dir(&user)?;
    fs::create_dir(&system)?;
    let user_file = user.join("config");
    let system_file = system.join("ssh_config");
    let keys = "IdentityFile %r/%n/key\nCertificateFile %r/%n/cert";
    fs::write(
        &user_file,
        format!("Port 2200\n{keys}\nSendEnv A\nMatch final\n SendEnv FINAL"),
    )?;
    fs::write(
        &system_file,
        format!("User fallback\nPort 2300\n{keys}\nSendEnv B"),
    )?;
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            home: Some(root.path().into()),
            ..Default::default()
        })
        .paths(Paths {
            user: Some(user_file.clone()),
            system: Some(system_file.clone()),
            ..Default::default()
        })
        .file_source(LocalFiles)
        .load()?;
    let (host, trace) = config.query("host").resolve_with_trace()?;
    assert_eq!(host.identity_files, ["%r/%n/key"; 2]);
    assert_eq!(host.certificate_files, ["%r/%n/cert"; 2]);
    assert_eq!(host.session.send_env, ["A", "B", "A", "FINAL", "B"]);
    assert_eq!(host.port, 2200);
    assert_eq!(host.user, "fallback");
    assert!(matches!(&trace.port, Origin::File(loc) if loc.path == user_file && loc.line == 1));
    assert!(matches!(&trace.user, Origin::File(loc) if loc.path == system_file && loc.line == 1));
    for (origins, line) in [(&trace.identity_files, 2), (&trace.certificate_files, 3)] {
        let [Origin::File(a), Origin::File(b)] = origins.as_slice() else {
            panic!("unexpected file origins: {origins:?}");
        };
        assert_eq!((&a.path, a.line), (&user_file, line));
        assert_eq!((&b.path, b.line), (&system_file, line + 1));
    }
    let (expanded, origins) = config.query("host").expand_paths().resolve_with_trace()?;
    assert_eq!(expanded.identity_files, ["fallback/host/key"; 2]);
    assert_eq!(expanded.certificate_files, ["fallback/host/cert"; 2]);
    assert_eq!(expanded.values("identityfile"), host.identity_files);
    assert_eq!(expanded.values("certificatefile"), host.certificate_files);
    assert_eq!(origins, trace);
    let (custom, overrides) = config
        .query("host")
        .user("cli")
        .port(2400)
        .resolve_with_trace()?;
    assert_eq!((custom.user.as_str(), custom.port), ("cli", 2400));
    assert!(!format!("{custom:?}").contains("cli"));
    assert_eq!(overrides.user, Origin::CommandLine);
    assert_eq!(overrides.port, Origin::CommandLine);
    assert_eq!(config.resolve("host")?, host);
    assert_eq!(
        config.query("host").expand_paths().resolve_with_trace()?,
        (expanded, origins)
    );
    Ok(())
}

#[test]
fn proxy_selection_includes_explicit_disabling() -> Result<()> {
    let host = SshConfig::parse("ProxyJump none\nProxyJump ignored\nProxyCommand nc %h %p")?
        .resolve("host")?;
    assert_eq!(host.values("proxyjump"), ["none"]);
    assert_eq!(host.proxy, Some(Proxy::Command("nc %h %p".into())));
    let host = SshConfig::parse("ProxyCommand none\nProxyJump relay\nProxyCommand ignored")?
        .resolve("host")?;
    assert_eq!(host.values("proxycommand"), ["none"]);
    assert!(host.values("proxyjump").is_empty());
    assert_eq!(host.proxy, None);
    let host = SshConfig::parse("ProxyCommand nc %h %p\nProxyJump relay")?.resolve("host")?;
    assert_eq!(host.proxy, Some(Proxy::Command("nc %h %p".into())));
    let host = SshConfig::parse("ProxyJump me@[::1]:2200,relay # jump\nProxyCommand none")?
        .resolve("host")?;
    assert_eq!(host.values("proxyjump"), ["me@[::1]:2200,relay"]);
    assert!(matches!(host.proxy,Some(Proxy::Jump(hops)) if hops.len()==2));
    Ok(())
}

#[test]
fn only_the_final_matching_jump_is_a_loop() -> Result<()> {
    for chain in ["target", "relay,target", "relay,alice@target:22"] {
        let config = SshConfig::parse(&format!(
            "HostName target\nProxyJump {chain}\nProxyJump ignored"
        ))?;
        let error = config.query("alias").user("alice").resolve().unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidValue);
        assert_eq!(error.location.unwrap().line, 2);
    }
    for chain in ["target,relay", "bob@target", "target:2222"] {
        SshConfig::parse(&format!("ProxyJump {chain}"))?
            .query("target")
            .user("alice")
            .resolve()?;
    }
    SshConfig::parse("ProxyJump target")?
        .query("target")
        .port(2222)
        .resolve()?;
    Ok(())
}

#[test]
fn jump_chain_and_port_are_available_to_expansion() -> Result<()> {
    let config = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("tester".into()),
            home: Some("/home/tester".into()),
            ..Default::default()
        })
        .parse(concat!(
            "Port 00222\n",
            "ProxyJump ssh://alice@relay:https,[::1],bob@[2001:db8::1]:2222\n",
            "ProxyCommand ignored\nIdentityFile %j/%p",
        ))?;
    let host = config.query("host").expand_paths().resolve()?;
    assert_eq!(host.values("port"), ["222"]);
    assert_eq!(host.port, 222);
    let Some(Proxy::Jump(hops)) = &host.proxy else {
        panic!("expected jump chain")
    };
    assert_eq!(hops.len(), 3);
    assert_eq!(hops[0].user.as_deref(), Some("alice"));
    assert_eq!(hops[0].hostname, "relay");
    assert_eq!(hops[0].port, Some(443));
    assert_eq!(hops[1].user, None);
    assert_eq!(hops[1].port, None);
    assert_eq!(hops[2].hostname, "2001:db8::1");
    assert_eq!(hops[2].port, Some(2222));
    assert_eq!(host.identity_files, ["2001:db8::1/222"]);
    for (name, number) in [("ssh", 22), ("http", 80), ("https", 443)] {
        let host = SshConfig::parse(&format!("Port {name}"))?.resolve("host")?;
        assert_eq!(host.port, number);
        assert_eq!(host.values("port"), [number.to_string()]);
    }
    Ok(())
}

#[test]
fn jump_uri_usernames_are_decoded_only_for_typed_hops() -> Result<()> {
    let raw = "ssh://a+b%2Bc%40%C3%A9;ignored@relay,me+%40@plain,ssh://bob%20smith@target";
    let config = SshConfig::parse(&format!("ProxyJump {raw}"))?;
    let host = config.query("target").user("other").resolve()?;
    let Some(Proxy::Jump(hops)) = &host.proxy else {
        panic!("expected jump chain")
    };
    assert_eq!(host.values("proxyjump"), [raw]);
    assert_eq!(hops.len(), 3);
    assert_eq!(hops[0].user.as_deref(), Some("a b+c@é"));
    assert_eq!(hops[1].user.as_deref(), Some("me+%40"));
    assert_eq!(hops[2].user.as_deref(), Some("bob smith"));
    let error = config
        .query("target")
        .user("bob smith")
        .resolve()
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidValue);
    assert_eq!(error.location.unwrap().line, 1);
    for name in ["%", "%0", "%gg", "%00", "%FF", "%C3%28", "a@b", ";params"] {
        let config = SshConfig::parse(&format!("ProxyJump first,ssh://{name}@relay,last"))?;
        let error = config.resolve("target").unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidValue, "{name}");
        assert_eq!(error.location.unwrap().line, 1);
    }
    Ok(())
}

#[test]
fn optional_paths_and_commands_distinguish_disabled_and_absent() -> Result<()> {
    let absent = SshConfig::parse("")?.resolve("host")?;
    assert_eq!(absent.auth.identity_agent, None);
    assert_eq!(absent.connection.version_addendum, None);
    let disabled = SshConfig::parse(concat!(
        "ControlPath none\n",
        "IdentityAgent none\n",
        "ForwardAgent TRUE\n",
        "RemoteCommand none\n",
        "VersionAddendum none",
    ))?
    .resolve("host")?;
    assert_eq!(disabled.connection.control_path, None);
    assert_eq!(disabled.auth.identity_agent.as_deref(), Some("none"));
    assert_eq!(disabled.forwarding.forward_agent_socket, None);
    assert_eq!(disabled.session.remote_command, None);
    assert_eq!(disabled.connection.version_addendum.as_deref(), Some(""));
    assert_eq!(disabled.values("controlpath"), ["none"]);
    assert_eq!(disabled.values("versionaddendum"), ["none"]);
    let host = SshConfig::parse(concat!(
        "ControlPath /tmp/control\n",
        "IdentityAgent /tmp/agent\n",
        "ForwardAgent /tmp/forward\n",
        "RemoteCommand echo hello\n",
        "LocalCommand echo local\n",
        "PermitLocalCommand yes\n",
        "VersionAddendum client",
    ))?
    .resolve("host")?;
    assert_eq!(
        host.connection.control_path.as_deref(),
        Some("/tmp/control")
    );
    assert_eq!(host.auth.identity_agent.as_deref(), Some("/tmp/agent"));
    assert_eq!(
        host.forwarding.forward_agent_socket.as_deref(),
        Some("/tmp/forward")
    );
    assert_eq!(host.session.remote_command.as_deref(), Some("echo hello"));
    assert_eq!(host.session.local_command.as_deref(), Some("echo local"));
    assert!(host.session.permit_local_command);
    assert_eq!(host.connection.version_addendum.as_deref(), Some("client"));
    Ok(())
}

#[test]
fn empty_algorithm_removals_and_first_verbose_pattern() -> Result<()> {
    let host = SshConfig::parse("Ciphers -*\nMACs -\nLogVerbose first second\nLogVerbose third")?
        .resolve("host")?;
    assert!(host.algorithms.ciphers.is_empty());
    assert_eq!(
        host.algorithms.macs,
        SshConfig::parse("")?.resolve("host")?.algorithms.macs
    );
    assert_eq!(host.values("logverbose"), ["first"]);
    Ok(())
}

#[test]
fn environment_patterns_apply_in_order() -> Result<()> {
    let host = SshConfig::parse(
        "SendEnv LANG LC_A LC_B TEST\nSendEnv -LC_* LC_C -TEST\nSetEnv A=1 B=2 A=3\nSetEnv C=4",
    )?
    .resolve("host")?;
    assert_eq!(host.session.send_env, ["LANG", "LC_C"]);
    assert_eq!(host.session.set_env, ["A=1", "B=2"]);
    Ok(())
}

#[test]
fn trust_and_timeouts() -> Result<()> {
    let host = SshConfig::parse(concat!(
        "Host other\n",
        "TCPKeepAlive no\n",
        "StrictHostKeyChecking yes\n",
        "VerifyHostKeyDNS ask\n",
        "UpdateHostKeys no\n",
        "ConnectTimeout 1m\n",
        "ServerAliveInterval 5s",
    ))?
    .resolve("host")?;
    assert!(host.values("TCPKeepAlive").is_empty());
    assert!(host.values("ConnectTimeout").is_empty());
    assert_eq!(host.connection.connect_timeout, None);
    assert_eq!(host.connection.server_alive_interval, Duration::ZERO);
    assert_eq!(host.connection.tcp_keep_alive, TcpKeepAlive::Transport);
    assert_eq!(
        host.host_key.strict_host_key_checking,
        StrictHostKeyChecking::Ask
    );
    assert_eq!(host.host_key.verify_host_key_dns, Confirmation::No);
    assert_eq!(host.host_key.update_host_keys, Confirmation::Yes);
    let host = SshConfig::parse(concat!(
        "ConnectTimeout 1h2m3s\n",
        "ServerAliveInterval 1m30\n",
        "ServerAliveCountMax 7\n",
        "TCPKeepAlive AlL\n",
        "StrictHostKeyChecking AcCePt-NeW\n",
        "UserKnownHostsFile one two\n",
        "UserKnownHostsFile three\n",
        "GlobalKnownHostsFile none",
    ))?
    .resolve("host")?;
    assert_eq!(
        host.connection.connect_timeout,
        Some(Duration::from_secs(3723))
    );
    assert_eq!(
        host.connection.server_alive_interval,
        Duration::from_secs(90)
    );
    assert_eq!(host.connection.server_alive_count_max, 7);
    assert_eq!(host.connection.tcp_keep_alive, TcpKeepAlive::All);
    assert_eq!(
        host.host_key.strict_host_key_checking,
        StrictHostKeyChecking::AcceptNew
    );
    assert_eq!(host.values("StrictHostKeyChecking"), ["AcCePt-NeW"]);
    assert_eq!(host.host_key.user_known_hosts_files, ["one", "two"]);
    assert!(host.host_key.global_known_hosts_files.is_empty());
    assert_eq!(host.host_key.update_host_keys, Confirmation::No);
    Ok(())
}

#[test]
fn trust_and_keepalive_aliases() -> Result<()> {
    assert_eq!("Off".parse(), Ok(StrictHostKeyChecking::No));
    assert_eq!("AcCePt-NeW".parse(), Ok(StrictHostKeyChecking::AcceptNew));
    assert_eq!("Ask".parse(), Ok(StrictHostKeyChecking::Ask));
    assert_eq!("Ask".parse(), Ok(Confirmation::Ask));
    assert_eq!("Transport".parse(), Ok(TcpKeepAlive::Transport));
    assert_eq!("ALL".parse(), Ok(TcpKeepAlive::All));
    for value in ["AcceptNew", "accept_new", "on", "all"] {
        assert!(value.parse::<StrictHostKeyChecking>().is_err());
    }
    for value in ["Off", "on", "accept-new"] {
        assert!(value.parse::<Confirmation>().is_err());
    }
    for value in ["Off", "on", "ask", "accept-new"] {
        assert!(value.parse::<TcpKeepAlive>().is_err());
    }
    for (value, strict, confirmation, keepalive) in [
        (
            "YeS",
            StrictHostKeyChecking::Yes,
            Confirmation::Yes,
            TcpKeepAlive::Transport,
        ),
        (
            "TrUe",
            StrictHostKeyChecking::Yes,
            Confirmation::Yes,
            TcpKeepAlive::Transport,
        ),
        (
            "nO",
            StrictHostKeyChecking::No,
            Confirmation::No,
            TcpKeepAlive::Off,
        ),
        (
            "FaLsE",
            StrictHostKeyChecking::No,
            Confirmation::No,
            TcpKeepAlive::Off,
        ),
    ] {
        assert_eq!(value.parse(), Ok(strict));
        assert_eq!(value.parse(), Ok(confirmation));
        assert_eq!(value.parse(), Ok(keepalive));
        let host = SshConfig::parse(&format!(
            "StrictHostKeyChecking {value}\n\
             VerifyHostKeyDNS {value}\n\
             UpdateHostKeys {value}\n\
             TCPKeepAlive {value}\n\
             StrictHostKeyChecking ask\n\
             VerifyHostKeyDNS ask\n\
             UpdateHostKeys ask\n\
             TCPKeepAlive all"
        ))?
        .resolve("host")?;
        assert_eq!(host.host_key.strict_host_key_checking, strict);
        assert_eq!(host.host_key.verify_host_key_dns, confirmation);
        assert_eq!(host.host_key.update_host_keys, confirmation);
        assert_eq!(host.connection.tcp_keep_alive, keepalive);
        for key in [
            "StrictHostKeyChecking",
            "VerifyHostKeyDNS",
            "UpdateHostKeys",
            "TCPKeepAlive",
        ] {
            assert_eq!(host.values(key), [value]);
        }
    }
    let host = SshConfig::parse(
        "StrictHostKeyChecking OfF\nVerifyHostKeyDNS AsK\nTCPKeepAlive TrAnSpOrT",
    )?
    .resolve("host")?;
    assert_eq!(
        host.host_key.strict_host_key_checking,
        StrictHostKeyChecking::No
    );
    assert_eq!(host.host_key.verify_host_key_dns, Confirmation::Ask);
    assert_eq!(host.host_key.update_host_keys, Confirmation::No);
    assert_eq!(host.connection.tcp_keep_alive, TcpKeepAlive::Transport);
    Ok(())
}

#[test]
fn later_values_can_fill_unset_timeout_components() -> Result<()> {
    let host = SshConfig::parse(concat!(
        "ConnectTimeout none\n",
        "ConnectTimeout 5.8s\n",
        "ConnectTimeout 7s\n",
        "ServerAliveInterval none\n",
        "ServerAliveInterval 2m\n",
        "ServerAliveInterval 3m\n",
        "RekeyLimit 1G\n",
        "RekeyLimit 2G 1h\n",
        "RekeyLimit 3G 2h",
    ))?
    .resolve("host")?;
    assert_eq!(
        host.connection.connect_timeout,
        Some(Duration::from_secs(5))
    );
    assert_eq!(host.values("ConnectTimeout"), ["5.8s"]);
    assert_eq!(host.values("ServerAliveInterval"), ["2m"]);
    assert_eq!(
        host.connection.server_alive_interval,
        Duration::from_secs(120)
    );
    assert_eq!(host.values("rekeylimit"), ["1G", "1h"]);
    let host = SshConfig::parse("RekeyLimit 1.5G none\nRekeyLimit 2G 30m")?.resolve("host")?;
    assert_eq!(host.values("rekeylimit"), ["1.5G", "30m"]);
    Ok(())
}

#[test]
fn forwarding_is_cleared_after_merging() -> Result<()> {
    let source = concat!(
        "DynamicForward 1080\n",
        "LocalForward [::1]:2222 host:22\n",
        "LocalForward [::1]:02222 host:ssh\n",
        "DynamicForward 1080\n",
        "RemoteForward 0\n",
        "RemoteForward /tmp/sock /tmp/other",
    );
    let host = SshConfig::parse(source)?.resolve("host")?;
    assert_eq!(host.forwarding.local_forwards.len(), 2);
    assert_eq!(host.forwarding.local_forwards[0].destination, None);
    assert_eq!(
        host.forwarding.local_forwards[1].destination.as_deref(),
        Some("host:22")
    );
    assert_eq!(host.forwarding.remote_forwards.len(), 2);
    let host = SshConfig::parse(&format!("ClearAllForwardings yes\n{source}"))?.resolve("host")?;
    assert!(
        host.forwarding.local_forwards.is_empty() && host.forwarding.remote_forwards.is_empty()
    );
    assert_eq!(host.values("dynamicforward"), ["1080"]);
    Ok(())
}

#[test]
fn modifiers_preserve_raw_lists_and_order() -> Result<()> {
    let host = SshConfig::parse(concat!(
        "Ciphers ^aes128-ctr\n",
        "MACs -umac-*\n",
        "HostKeyAlgorithms +ssh-rsa\n",
        "PubkeyAcceptedAlgorithms ssh-ed25519",
    ))?
    .resolve("host")?;
    assert_eq!(host.algorithms.ciphers[0], "aes128-ctr");
    assert_eq!(host.algorithms.ciphers.len(), 6);
    assert_eq!(host.values("MACs"), ["-umac-*"]);
    assert!(!host.algorithms.macs.iter().any(|m| m.starts_with("umac-")));
    assert_eq!(
        host.algorithms
            .host_key_algorithms
            .last()
            .map(String::as_str),
        Some("ssh-rsa")
    );
    assert_eq!(host.algorithms.pubkey_accepted_algorithms, ["ssh-ed25519"]);
    Ok(())
}

#[test]
fn agent_paths_validate_before_expanding_injected_variables() -> Result<()> {
    let host = SshConfig::builder()
        .isolated()
        .local(Local {
            user: Some("tester".into()),
            home: Some("/home/tester".into()),
            ..Default::default()
        })
        .env("ROOT", "/tmp")
        .env("SOCK", "agent")
        .parse("IdentityAgent $9_SOCK\nForwardAgent ${ROOT}/${SOCK}")?
        .query("host")
        .resolve()?;
    assert_eq!(host.auth.identity_agent.as_deref(), Some("$9_SOCK"));
    assert_eq!(
        host.forwarding.forward_agent_socket.as_deref(),
        Some("/tmp/agent")
    );
    assert_eq!(host.values("forwardagent"), ["${ROOT}/${SOCK}"]);
    for key in ["IdentityAgent", "ForwardAgent"] {
        for path in [
            "$",
            "$BAD-NAME",
            "$DIR/socket",
            "${}",
            "/tmp/${SOCK",
            "${ROOT}/${}",
        ] {
            let source = format!("Host other\n  {key} {path}");
            let error = SshConfig::parse(&source)?.resolve("host").unwrap_err();
            assert_eq!(error.kind, ErrorKind::InvalidValue, "{source}");
            let location = error.location.unwrap();
            assert_eq!((location.line, location.column), (2, 3));
        }
    }
    Ok(())
}

#[test]
fn keystroke_switches_are_case_sensitive() -> Result<()> {
    for value in ["yes", "true", "no", "false", "interval:1", "interval:1000"] {
        let source = format!("BatchMode YES\nObscureKeystrokeTiming {value}");
        assert!(SshConfig::parse(&source)?.resolve("host")?.auth.batch_mode);
    }
    Ok(())
}

#[test]
fn inactive_options_are_validated_without_refusing() -> Result<()> {
    for (key, invalid) in [
        ("TCPKeepAlive", "off"),
        ("StrictHostKeyChecking", "acceptnew"),
        ("VerifyHostKeyDNS", "off"),
        ("UpdateHostKeys", "off"),
    ] {
        for prefix in ["Host other".to_owned(), format!("{key} yes")] {
            let error = SshConfig::parse(&format!("{prefix}\n{key} {invalid}"))?
                .resolve("host")
                .unwrap_err();
            assert_eq!(error.kind, ErrorKind::InvalidValue);
            assert_eq!(error.location.unwrap().line, 2);
        }
    }
    for line in [
        "ConnectTimeout 1x",
        "AddressFamily inet4",
        "RekeyLimit .01K",
        "RekeyLimit 8E",
        "RekeyLimit 1.2.3M",
        "BatchMode sometimes",
        "ObscureKeystrokeTiming YES",
        "ObscureKeystrokeTiming FALSE",
        "ObscureKeystrokeTiming interval:0",
        "ObscureKeystrokeTiming interval:1001",
        "UserKnownHostsFile none file",
        "LocalForward 0 host:22",
        "Ciphers unknown",
        "SendEnv NAME=value",
        "ProxyJump host:70000",
    ] {
        let error = SshConfig::parse(&format!("Host other\n {line}"))?
            .resolve("host")
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidValue, "{line}");
        assert_eq!(error.location.unwrap().line, 2);
    }
    for family in ["AnY", "InEt", "iNeT6"] {
        let host = SshConfig::parse(&format!("AddressFamily {family}"))?.resolve("host")?;
        assert_eq!(host.values("AddressFamily"), [family]);
    }
    let config = SshConfig::parse("Host other\n RefuseConnection denied")?;
    assert_eq!(
        config.resolve("other").unwrap_err().kind,
        ErrorKind::Refused
    );
    let (host, trace) = config.query("host").resolve_with_trace()?;
    assert_eq!(host.port, 22);
    assert_eq!(trace.port, Origin::Default);
    assert_eq!(trace.identity_files, vec![Origin::Default; 6]);
    assert!(host.values("port").is_empty());
    Ok(())
}
