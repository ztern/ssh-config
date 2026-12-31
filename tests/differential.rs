use ssh_config::{
    Proxy, SshConfig,
    options::{Forward, StrictHostKeyChecking, TcpKeepAlive},
};
use std::{
    error::Error,
    fs,
    io::{self, Read, Seek},
    process::{Command, Output, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

struct Case {
    name: &'static str,
    config: &'static str,
    host: &'static str,
    overrides: bool,
    invalid: bool,
    empty_tag_and_command: bool,
}

const fn case(name: &'static str, config: &'static str) -> Case {
    Case {
        name,
        config,
        host: "macmini",
        overrides: false,
        invalid: false,
        empty_tag_and_command: false,
    }
}

const fn invalid(name: &'static str, config: &'static str) -> Case {
    Case {
        invalid: true,
        ..case(name, config)
    }
}

const CASES: &[Case] = &[
    case("first-value", "Host *\nPort 2200\nHost macmini\nPort 2222"),
    case(
        "specific-before-default",
        "Host macmini\nPort 2222\nHost *\nPort 2200\nUser demo",
    ),
    case(
        "identities",
        "Host *\nIdentityFile id_base\nHost macmini\nIdentityFile id_mac\nIdentityFile id_base",
    ),
    case(
        "negated-host",
        "Host * !macmini\nPort 2022\nHost macmini mini\nPort 2200",
    ),
    case(
        "case-and-quotes",
        "hOsT macmini\nUsEr = demo\nIdEnTiTyFiLe \"Example Keys/private key\"",
    ),
    Case {
        overrides: true,
        ..case("argument-precedence", "Host macmini\nPort 2222\nUser demo")
    },
    case(
        "include-order",
        "Include @ROOT@/first.conf @ROOT@/second.conf\nHost *\nPort 2022",
    ),
    case(
        "include-restore",
        "Host macmini\nInclude @ROOT@/other.conf\nPort 2202\nUser demo",
    ),
    case(
        "inactive-include",
        "Host other\nInclude @ROOT@/first.conf\nHost macmini\nUser demo",
    ),
    case(
        "match-originalhost",
        "Host macmini\nHostName mini.example.test\nMatch originalhost macmini host *.example.test\nPort 2229",
    ),
    case(
        "match-final",
        "Host macmini\nHostName mini.example.test\nUser first\nMatch final host mini.example.test\nUser final\nPort 2201",
    ),
    case("hostname-token", "Host mac*\nHostName %h.example.test"),
    case(
        "proxy-priority",
        "Host macmini\nProxyJump relay.example.test\nHost *\nProxyCommand none",
    ),
    case(
        "ignore-unknown",
        "IgnoreUnknown ExampleOption\nHost macmini\nExampleOption unused\nPort 2288",
    ),
    invalid(
        "unknown-before-ignore",
        "ExampleOption unused\nIgnoreUnknown ExampleOption",
    ),
    invalid("bad-port", "Host macmini\nPort 70000"),
    Case {
        host: "MacMini",
        ..case(
            "host-case",
            "Host macmini\nPort 2201\nHost MacMini\nPort 2202\nMatch originalhost MacMini\nUser mixed",
        )
    },
    case(
        "ordered-sendenv-final",
        "SendEnv LANG LC_*\nMatch final\nSendEnv FINAL_A FINAL_B",
    ),
    case(
        "sendenv-removal",
        "SendEnv LANG LC_TIME LC_ALL TERM\nSendEnv -LC_* EXTRA",
    ),
    case(
        "certificates",
        "CertificateFile first.pub\nCertificateFile \"second cert.pub\"\nCertificateFile first.pub",
    ),
    case(
        "identity-alias",
        "IdentityFile2 id_one\nIdentityFile id_two",
    ),
    case("tagged", "Tag build\nMatch tagged build\nPort 2234"),
    case(
        "match-user",
        "User dev\nMatch user dev originalhost mac*\nPort 2235",
    ),
    case(
        "negated-final",
        "Match !final\nPort 2203\nMatch canonical\nSendEnv SECOND_PASS",
    ),
    case(
        "forwards-and-timeouts",
        "LocalForward 8080 127.0.0.1:80\nRemoteForward 9080 127.0.0.1:90\nDynamicForward 1080\nConnectTimeout 1m30s\nChannelTimeout session=2m\nPort 2223",
    ),
    invalid("invalid-timeout", "ConnectTimeout 3x"),
    invalid("invalid-forward", "LocalForward 8080"),
    case("client-defaults", "Host *"),
    case(
        "user-and-setenv-tokens",
        "HostName mini.example.test\nPort 2244\nUser %n-%h-%p\nSendEnv LANG LC_*\nSetEnv LABEL=%n-%h-%p LOGIN=%r PAIR=x=%p",
    ),
    case(
        "uppercase-final-rescan",
        "Host macmini\nHostName MINI.Example.Test\nMatch final\nSendEnv FINAL\nHost MINI.Example.Test\nPort 2231\nHost mini.example.test\nPort 2232",
    ),
    case(
        "match-host-case",
        "Host MACMINI\nSendEnv HOST_UPPER\nHost macmini\nSendEnv HOST_LOWER\nMatch host MACMINI\nSendEnv MATCH_UPPER\nMatch host macmini\nSendEnv MATCH_LOWER",
    ),
    case(
        "proxyjump-none-first",
        "ProxyJump none\nProxyJump relay.example.test",
    ),
    Case {
        empty_tag_and_command: true,
        ..case(
            "empty-tag-and-command",
            "Match tagged \"\"\nPort 2220\nMatch command \"\"\nUser empty",
        )
    },
    case(
        "repeated-include",
        "Include @ROOT@/repeat.conf\nSendEnv MIDDLE\nIdentityFile middle\nInclude @ROOT@/repeat.conf",
    ),
    case(
        "algorithm-first-value",
        "Ciphers aes256-ctr,aes128-ctr\nCiphers aes192-ctr\nMACs hmac-sha2-512,hmac-sha2-256\nMACs hmac-sha2-256",
    ),
    case(
        "algorithm-removal",
        "Ciphers -chacha*,*gcm*,aes192-ctr\nMACs -umac*,*etm*,hmac-sha1",
    ),
    case(
        "timeout-none",
        "ConnectTimeout none\nServerAliveInterval 0\nTCPKeepAlive no\nStrictHostKeyChecking no",
    ),
    case(
        "timeout-zero",
        "ConnectTimeout 0\nServerAliveInterval 1m5s\nServerAliveCountMax 5\nTCPKeepAlive all\nStrictHostKeyChecking accept-new",
    ),
    case(
        "known-hosts-none",
        "UserKnownHostsFile none\nStrictHostKeyChecking yes\nConnectionAttempts 3\nBatchMode yes\nIdentitiesOnly yes",
    ),
    case(
        "match-version-default",
        "Match version OpenSSH_*\n Port 2261\nMatch !version OpenSSH_*\n Port 2262",
    ),
    case(
        "match-version-negated",
        "Match !version Other_* originalhost macmini\n User versioned\n Port 2263",
    ),
    case(
        "include-effective-host",
        "Host macmini\n HostName first\n Include @ROOT@/%h.conf\n User after_include",
    ),
    case(
        "final-original-and-expanded",
        "Host macmini\n HostName %h.example.test\n User original\nMatch final originalhost macmini host macmini.example.test\n User changed\n Port 2264\n IdentityFile final_%n_%h",
    ),
    case(
        "comment-only-blocks",
        "Host # disabled\n Port 2299\nHost macmini\n Include # empty\n Port 2271",
    ),
    case("escaped-include", "Include @ROOT@/f\\irst.conf\nPort 2272"),
];

fn run(command: &mut Command) -> io::Result<Output> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let status = match child.wait_timeout(Duration::from_secs(5)) {
        Ok(Some(status)) => status,
        result => {
            let error = result
                .err()
                .unwrap_or_else(|| io::ErrorKind::TimedOut.into());
            if let Err(kill) = child.kill() {
                eprintln!("Failed to kill ssh: {kill}");
                if let Err(wait) = child.try_wait() {
                    eprintln!("Failed to check ssh status: {wait}");
                }
            } else if let Err(wait) = child.wait() {
                eprintln!("Failed to reap ssh: {wait}");
            }
            return Err(error);
        }
    };
    let mut output = Output {
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    stdout.rewind()?;
    stderr.rewind()?;
    stdout.read_to_end(&mut output.stdout)?;
    stderr.read_to_end(&mut output.stderr)?;
    Ok(output)
}

fn forward(rule: &Forward) -> Option<String> {
    let destination = rule.destination.as_ref()?;
    let (host, port) = destination.split_once(':').expect("fixed IPv4 forward");
    Some(format!("{} [{host}]:{port}", rule.listen))
}

fn compare(case: &Case) -> Result<usize, Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    let path = root.join("config");
    let mut config = case.config.to_owned();
    if config.contains("@ROOT@") {
        let prefix = root.to_str().ok_or("non-UTF-8 temporary path")?;
        if !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            return Err("unsafe Include path".into());
        }
        fs::write(root.join("first.conf"), "Host macmini\nPort 2301\n")?;
        fs::write(
            root.join("second.conf"),
            "Host *\nPort 2302\nUser included\n",
        )?;
        fs::write(root.join("other.conf"), "Host other\nUser other\n")?;
        fs::write(
            root.join("repeat.conf"),
            "SendEnv REPEATED\nIdentityFile repeated\n",
        )?;
        config = config.replace("@ROOT@", prefix);
    }
    fs::write(&path, format!("{config}\nHost *\nUser fallback\n"))?;
    let mut command = Command::new("ssh");
    command
        .current_dir(&root)
        .args(["-G", "-T", "-F"])
        .arg(&path);
    if case.overrides {
        command.args(["-p", "2299", "-l", "override"]);
    }
    let output = run(command.arg(case.host))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("{} {} {stderr}", case.name, output.status);
    let resolved = SshConfig::from_path(&path).and_then(|config| {
        let mut query = config.query(case.host);
        if case.empty_tag_and_command {
            query = query.tag("").command("");
        }
        if case.overrides {
            query = query.port(2299).user("override");
        }
        query.resolve()
    });
    if case.invalid {
        assert_eq!(output.status.code(), Some(255), "{}: {stderr}", case.name);
        assert!(resolved.is_err(), "{} accepted by library", case.name);
        return Ok(0);
    }
    assert!(output.status.success(), "{}: {stderr}", case.name);
    let resolved = resolved?;
    let stdout = String::from_utf8(output.stdout)?;
    let values = |key: &str| {
        stdout
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter_map(|(name, value)| (name == key).then_some(value))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        resolved.original_host, case.host,
        "{} original host",
        case.name
    );
    let timeout = resolved
        .connection
        .connect_timeout
        .map_or_else(|| "none".to_owned(), |d| d.as_secs().to_string());
    let keepalive = match resolved.connection.tcp_keep_alive {
        TcpKeepAlive::Off => "false",
        TcpKeepAlive::Transport => "true",
        TcpKeepAlive::All => "all",
    };
    let strict = match resolved.host_key.strict_host_key_checking {
        StrictHostKeyChecking::Yes => "true",
        StrictHostKeyChecking::No => "false",
        StrictHostKeyChecking::Ask => "ask",
        StrictHostKeyChecking::AcceptNew => "accept-new",
    };
    let yes_no = |enabled| {
        if enabled {
            "yes".to_owned()
        } else {
            "no".to_owned()
        }
    };
    let (proxy_jump, proxy_command) = match &resolved.proxy {
        Some(Proxy::Jump(_)) => (resolved.values("proxyjump").to_vec(), Vec::new()),
        Some(Proxy::Command(command)) => (Vec::new(), vec![command.clone()]),
        None => (Vec::new(), Vec::new()),
    };
    let mut fields = vec![
        ("connecttimeout", vec![timeout]),
        (
            "connectionattempts",
            vec![resolved.connection.connection_attempts.to_string()],
        ),
        (
            "serveraliveinterval",
            vec![
                resolved
                    .connection
                    .server_alive_interval
                    .as_secs()
                    .to_string(),
            ],
        ),
        (
            "serveralivecountmax",
            vec![resolved.connection.server_alive_count_max.to_string()],
        ),
        ("tcpkeepalive", vec![keepalive.to_owned()]),
        ("stricthostkeychecking", vec![strict.to_owned()]),
        ("batchmode", vec![yes_no(resolved.auth.batch_mode)]),
        (
            "identitiesonly",
            vec![yes_no(resolved.auth.identities_only)],
        ),
        ("setenv", resolved.session.set_env),
        (
            "localforward",
            resolved
                .forwarding
                .local_forwards
                .iter()
                .filter_map(forward)
                .collect(),
        ),
        (
            "remoteforward",
            resolved
                .forwarding
                .remote_forwards
                .iter()
                .filter_map(forward)
                .collect(),
        ),
        (
            "dynamicforward",
            resolved
                .forwarding
                .local_forwards
                .iter()
                .filter(|f| f.destination.is_none())
                .map(|f| f.listen.clone())
                .collect(),
        ),
        ("hostname", vec![resolved.hostname]),
        ("user", vec![resolved.user]),
        ("port", vec![resolved.port.to_string()]),
        ("identityfile", resolved.identity_files),
        ("certificatefile", resolved.certificate_files),
        ("proxyjump", proxy_jump),
        ("proxycommand", proxy_command),
        ("sendenv", resolved.session.send_env),
    ];
    let configured = |key: &str| {
        case.config.lines().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(key))
        })
    };
    if configured("ciphers") {
        fields.push(("ciphers", vec![resolved.algorithms.ciphers.join(",")]));
    }
    if configured("macs") {
        fields.push(("macs", vec![resolved.algorithms.macs.join(",")]));
    }
    if configured("userknownhostsfile") {
        assert_eq!(
            resolved.host_key.user_known_hosts_files.is_empty(),
            values("userknownhostsfile") == ["none"],
            "{} known hosts",
            case.name
        );
        let files = if resolved.host_key.user_known_hosts_files.is_empty() {
            "none".to_owned()
        } else {
            resolved.host_key.user_known_hosts_files.join(" ")
        };
        fields.push(("userknownhostsfile", vec![files]));
    }
    let count = fields.len();
    let mut mismatches = Vec::new();
    for (key, expected) in fields {
        let actual = values(key);
        if actual != expected {
            mismatches.push(format!("{key}: ssh {actual:?}, library {expected:?}"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{}: {}",
        case.name,
        mismatches.join("\n")
    );
    Ok(count)
}

#[test]
#[ignore = "runs installed OpenSSH against reviewed, isolated configurations"]
fn differential() -> Result<(), Box<dyn Error>> {
    let version = run(Command::new("ssh").arg("-V"))?;
    eprintln!(
        "{} {}{}",
        version.status,
        String::from_utf8_lossy(&version.stdout),
        String::from_utf8_lossy(&version.stderr)
    );
    assert!(version.status.success());
    let mut failed = Vec::new();
    let mut fields = 0;
    for case in CASES {
        match std::panic::catch_unwind(|| compare(case)) {
            Ok(Ok(count)) => fields += count,
            Ok(Err(error)) => failed.push(format!("{}: {error}", case.name)),
            Err(_) => failed.push(case.name.to_owned()),
        }
    }
    eprintln!(
        "{} cases, {} passed, {fields} ssh -G fields matched in passing cases",
        CASES.len(),
        CASES.len() - failed.len()
    );
    assert!(failed.is_empty(), "Failures: {}", failed.join("\n"));
    Ok(())
}
