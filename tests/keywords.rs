use ssh_config::{
    ErrorKind, SshConfig,
    document::{Document, KeywordStatus},
};
use std::collections::HashSet;

const IGNORED: &[&str] = &["Protocol 2"];
const DEPRECATED: &[&str] = &[
    "Cipher 3des",
    "FallBackToRsh no",
    "GlobalKnownHostsFile2 /example/global2",
    "RhostsAuthentication no",
    "UserKnownHostsFile2 /example/user2",
    "UseRoaming no",
    "UseRsh no",
    "UsePrivilegedPort no",
];
const UNSUPPORTED: &[&str] = &[
    "AFSTokenPassing no",
    "KerberosAuthentication no",
    "KerberosTgtPassing no",
    "RSAAuthentication no",
    "RhostsRSAAuthentication no",
    "CompressionLevel 6",
];
const BUILD_CONDITIONAL: &[&str] = &[
    "GSSAPIAuthentication yes",
    "GSSAPIDelegateCredentials yes",
    "PKCS11Provider /example/provider.so",
    "SmartcardDevice /example/card.so",
];
const ACTIVE: &[&str] = &[
    "ForwardAgent yes",
    "ForwardX11 yes",
    "ForwardX11Trusted yes",
    "ForwardX11Timeout 30m",
    "ExitOnForwardFailure yes",
    "XAuthLocation /example/xauth",
    "GatewayPorts yes",
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "KbdInteractiveDevices pam",
    "ChallengeResponseAuthentication no",
    "SkeyAuthentication no",
    "TISAuthentication no",
    "PubkeyAuthentication no",
    "DSAAuthentication no",
    "HostbasedAuthentication yes",
    "IdentityFile /example/key",
    "IdentityFile2 /example/key2",
    "IdentitiesOnly yes",
    "CertificateFile /example/cert.pub",
    "AddKeysToAgent confirm",
    "IdentityAgent /example/agent.sock",
    "HostName target.example",
    "HostKeyAlias server-key",
    "ProxyCommand proxy-helper",
    "Port 2201",
    "Ciphers aes128-ctr",
    "MACs hmac-sha2-256",
    "RemoteForward 8081 localhost:81",
    "LocalForward 8082 localhost:82",
    "PermitRemoteOpen localhost:83",
    "User alice",
    "Host sample",
    "Match all",
    "Tag staging",
    "EscapeChar ^Z",
    "GlobalKnownHostsFile /example/global",
    "UserKnownHostsFile /example/known",
    "ConnectionAttempts 3",
    "BatchMode yes",
    "CheckHostIP yes",
    "StrictHostKeyChecking accept-new",
    "Compression yes",
    "TCPKeepAlive no",
    "KeepAlive no",
    "NumberOfPasswordPrompts 2",
    "SyslogFacility LOCAL3",
    "LogLevel DEBUG2",
    "LogVerbose readconf.c:*:*",
    "DynamicForward 1080",
    "PreferredAuthentications publickey,password",
    "HostKeyAlgorithms ssh-ed25519",
    "CASignatureAlgorithms rsa-sha2-512",
    "BindAddress 192.0.2.1",
    "BindInterface net0",
    "ClearAllForwardings yes",
    "EnableSSHKeysign yes",
    "VerifyHostKeyDNS ask",
    "NoHostAuthenticationForLocalhost yes",
    "RekeyLimit 1G 2h",
    "ConnectTimeout 15",
    "AddressFamily inet6",
    "ServerAliveInterval 20",
    "ServerAliveCountMax 4",
    "SendEnv LANG",
    "SetEnv MODE=test",
    "ControlPath /example/control",
    "ControlMaster auto",
    "ControlPersist 5m",
    "HashKnownHosts yes",
    "Include /example/config",
    "Tunnel ethernet",
    "TunnelDevice 1:2",
    "LocalCommand local-helper",
    "PermitLocalCommand yes",
    "RemoteCommand remote-helper",
    "VisualHostKey yes",
    "KexAlgorithms curve25519-sha256",
    "IPQoS af21 cs1",
    "RequestTTY force",
    "SessionType subsystem",
    "StdinNull yes",
    "ForkAfterAuthentication yes",
    "ProxyUseFdpass yes",
    "CanonicalDomains example.org",
    "CanonicalizeFallbackLocal no",
    "CanonicalizeHostname no",
    "CanonicalizeMaxDots 2",
    "CanonicalizePermittedCNAMEs none",
    "StreamLocalBindMask 0177",
    "StreamLocalBindUnlink yes",
    "RevokedHostKeys /example/revoked",
    "FingerprintHash sha256",
    "UpdateHostKeys ask",
    "HostbasedAcceptedAlgorithms rsa-sha2-256",
    "HostbasedKeyTypes ssh-ed25519",
    "PubkeyAcceptedAlgorithms rsa-sha2-512",
    "PubkeyAcceptedKeyTypes ssh-ed25519",
    "IgnoreUnknown FutureOption",
    "ProxyJump relay.example",
    "SecurityKeyProvider internal",
    "KnownHostsCommand known-helper",
    "RequiredRSASize 2048",
    "EnableEscapeCommandline yes",
    "ObscureKeystrokeTiming interval:40",
    "ChannelTimeout session=5m",
    "VersionAddendum example-client",
    "RefuseConnection denied",
    "WarnWeakCrypto no",
];

fn canonical(keyword: &str) -> &str {
    match keyword {
        "smartcarddevice" => "pkcs11provider",
        "challengeresponseauthentication" | "skeyauthentication" | "tisauthentication" => {
            "kbdinteractiveauthentication"
        }
        "dsaauthentication" => "pubkeyauthentication",
        "identityfile2" => "identityfile",
        "keepalive" => "tcpkeepalive",
        "hostbasedkeytypes" => "hostbasedacceptedalgorithms",
        "pubkeyacceptedkeytypes" => "pubkeyacceptedalgorithms",
        _ => keyword,
    }
}

#[test]
fn openssh_10_6_p1_keywords_round_trip() {
    use KeywordStatus::{Active, Ignored};
    let mut seen = HashSet::new();
    for (cases, status) in [
        (IGNORED, Ignored),
        (DEPRECATED, Ignored),
        (UNSUPPORTED, Ignored),
        (BUILD_CONDITIONAL, Active),
        (ACTIVE, Active),
    ] {
        for &line in cases {
            let (name, value) = line.split_once(' ').unwrap();
            let keyword = name.to_ascii_lowercase();
            assert!(seen.insert(keyword.clone()), "duplicate {keyword}");
            for input in [
                format!("\t{line}\r\n"),
                format!("{} {value}", name.to_ascii_uppercase()),
            ] {
                let doc = Document::parse("example", &input).expect(line);
                assert_eq!(doc.to_string(), input, "{line}");
                assert_eq!(doc.directives.len(), 1, "{line}");
                let directive = &doc.directives[0];
                assert_eq!(directive.status, status, "{line}");
                assert_eq!(directive.keyword, canonical(&keyword), "{input}");
            }
        }
    }
    assert_eq!(seen.len(), 128);
    assert_eq!(ACTIVE.len() + BUILD_CONDITIONAL.len(), 113);
}

#[test]
fn inactive_keywords_are_ignored() {
    for &line in IGNORED.iter().chain(DEPRECATED).chain(UNSUPPORTED) {
        let config = SshConfig::parse(line).expect(line);
        let host = config.query("sample").user("demo").resolve().expect(line);
        assert!(
            host.values(line.split_once(' ').unwrap().0).is_empty(),
            "{line}"
        );
    }
}

#[test]
fn active_keywords_resolve_offline() {
    for &line in ACTIVE.iter().chain(BUILD_CONDITIONAL) {
        let (keyword, value) = line.split_once(' ').unwrap();
        let config = SshConfig::parse(line).expect(line);
        let result = if keyword == "User" {
            config.resolve("sample")
        } else {
            config.query("sample").user("demo").resolve()
        };
        match keyword {
            "Include" => assert_eq!(result.unwrap_err().kind, ErrorKind::MissingContext),
            "RefuseConnection" => assert_eq!(result.unwrap_err().kind, ErrorKind::Refused),
            "Host" | "Match" => {
                result.expect(line);
                let config = SshConfig::parse(&format!("{line}\nPort 2201")).expect(line);
                assert_eq!(config.resolve("sample").expect(line).port, 2201, "{line}");
                let other = config.resolve("other").expect(line);
                assert_eq!(
                    other.port,
                    if keyword == "Host" { 22 } else { 2201 },
                    "{line}"
                );
            }
            _ => {
                let host = result.expect(line);
                let keyword_lower = keyword.to_ascii_lowercase();
                let key = canonical(&keyword_lower);
                match keyword {
                    "IPQoS" | "RekeyLimit" => {
                        let (first, second) = value.split_once(' ').unwrap();
                        assert_eq!(host.values(key), [first, second], "{line}");
                    }
                    _ => assert_eq!(host.values(key), [value], "{line}"),
                }
                let inactive = SshConfig::parse(&format!("Host other\n{line}"))
                    .expect(line)
                    .resolve("sample")
                    .expect(line);
                assert!(inactive.values(key).is_empty(), "{line}");
                match keyword {
                    "User" => assert_eq!(host.user, value),
                    "HostName" => assert_eq!(host.hostname, value),
                    "Port" => assert_eq!(host.port, 2201),
                    "IdentityFile" | "IdentityFile2" => assert_eq!(host.identity_files, [value]),
                    "BatchMode"
                    | "StrictHostKeyChecking"
                    | "Ciphers"
                    | "ServerAliveInterval"
                    | "GSSAPIAuthentication"
                    | "GSSAPIDelegateCredentials"
                    | "PKCS11Provider" => assert_eq!(host.values(keyword), [value], "{line}"),
                    _ => (),
                }
            }
        }
    }
}

#[test]
fn aliases_share_the_canonical_option() {
    for &line in ACTIVE.iter().chain(BUILD_CONDITIONAL) {
        let (name, value) = line.split_once(' ').unwrap();
        let name = name.to_ascii_lowercase();
        let key = canonical(&name);
        if key == name {
            continue;
        }
        let other = match key {
            "identityfile" => "/example/other-key",
            "pkcs11provider" => "/example/other.so",
            "hostbasedacceptedalgorithms" | "pubkeyacceptedalgorithms" => "rsa-sha2-256",
            _ => "yes",
        };
        let canonical_line = format!("{key} {other}");
        for (input, first, second) in [
            (format!("{line}\n{canonical_line}"), value, other),
            (format!("{canonical_line}\n{line}"), other, value),
        ] {
            let config = SshConfig::parse(&input).expect(&input);
            let host = config.query("sample").user("demo").resolve().expect(&input);
            if key == "identityfile" {
                assert_eq!(host.identity_files, [first, second], "{input}");
            } else {
                assert_eq!(host.values(key), [first], "{input}");
            }
        }
    }
}
