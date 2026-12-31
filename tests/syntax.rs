use ssh_config::{
    ErrorKind, SshConfig,
    document::{Document, KeywordStatus, SectionKind},
};

#[test]
fn preserves_source_and_byte_ranges() {
    let source = "# café\r\n\t  UsEr = \"Jane Doe\" # note  \r\n\r\nHost=*";
    let doc = Document::parse("config", source).unwrap();
    assert_eq!(doc.to_string(), source);
    assert_eq!(doc.directives.len(), 2);
    let user = &doc.directives[0];
    assert_eq!(user.keyword, "user");
    assert_eq!(user.args, ["Jane Doe"]);
    assert_eq!((user.location.line, user.location.column), (2, 4));
    assert_eq!(
        &source[user.location.span.clone()],
        "UsEr = \"Jane Doe\" # note  "
    );
    assert_eq!(&source[doc.directives[1].location.span.clone()], "Host=*");
}

#[test]
fn splits_quoted_and_escaped_words() {
    let doc = Document::parse(
        "config",
        r#"Include pre'suf fix' foo\ bar a#b "a\ b" \q \\ \" # 'ignored"#,
    )
    .unwrap();
    assert_eq!(
        doc.directives[0].args,
        ["presuf fix", "foo bar", "a#b", "a\\ b", "\\q", "\\", "\""]
    );
}

#[test]
fn retains_empty_match_tagged_argument() {
    let doc = Document::parse("config", r#"Match tagged """#).unwrap();
    assert_eq!(doc.directives[0].args, ["tagged", ""]);
}

#[test]
fn retains_empty_match_command_argument() {
    let doc = Document::parse("config", r#"Match command """#).unwrap();
    assert_eq!(doc.directives[0].args, ["command", ""]);
}

#[test]
fn rejects_empty_match_criteria_and_required_values() {
    let source =
        "Host # disabled\r\n Port 2200\r\nHost example\r\n Include # disabled\r\n Port 2201";
    let doc = Document::parse("config", source).unwrap();
    assert_eq!(doc.to_string(), source);
    for (index, line) in [(0, "Host # disabled"), (3, "Include # disabled")] {
        let directive = &doc.directives[index];
        assert!(directive.args.is_empty());
        assert_eq!(&source[directive.location.span.clone()], line);
    }
    let config = SshConfig::parse(source).unwrap();
    assert_eq!(config.resolve("example").unwrap().port, 2201);

    for text in [
        "Host",
        "Include",
        r#"Host """#,
        r#"Include """#,
        "User # missing",
        "Match # missing",
        r#"Match """#,
        r#"Match host """#,
        r#"Match user """#,
        "Match tagged",
        "Match command",
    ] {
        assert!(
            SshConfig::parse(text)
                .and_then(|config| config.resolve("example"))
                .is_err(),
            "{text}"
        );
    }
}

#[test]
fn empty_remote_forward_target_selects_dynamic_forwarding() {
    let doc = Document::parse("config", r#"RemoteForward 8080 """#).unwrap();
    assert_eq!(doc.directives[0].args, ["8080"]);
    assert_eq!(
        Document::parse("config", r#"LocalForward 8080 """#)
            .unwrap_err()
            .kind,
        ErrorKind::MissingArgument
    );
}

#[test]
fn keeps_command_tails_after_quote_checks() {
    for key in [
        "LocalCommand",
        "RemoteCommand",
        "ProxyCommand",
        "KnownHostsCommand",
    ] {
        let doc = Document::parse("config", format!("{key} = echo  'a b' # text  \r\n")).unwrap();
        assert_eq!(doc.directives[0].args, ["echo  'a b' # text"]);
        assert_eq!(
            Document::parse("config", format!("{key} 'bad"))
                .unwrap_err()
                .kind,
            ErrorKind::Syntax
        );
    }
}

#[test]
fn distinguishes_aliases_and_deferred_keywords() {
    use KeywordStatus::*;
    for (key, canonical, status) in [
        ("SmartcardDevice", "pkcs11provider", Active),
        ("KeepAlive", "tcpkeepalive", Active),
        ("Protocol", "protocol", Ignored),
        ("RSAAuthentication", "rsaauthentication", Ignored),
        ("UseKeychain", "usekeychain", Unsupported),
        ("FutureOption", "futureoption", Unknown),
    ] {
        let doc = Document::parse("config", format!("{key} yes")).unwrap();
        let directive = &doc.directives[0];
        assert_eq!(
            (directive.keyword.as_str(), directive.status),
            (canonical, status)
        );
    }
}

#[test]
fn resolves_builtin_services_and_zero_padded_ports() {
    for (value, expected) in [("ssh", 22), ("http", 80), ("https", 443), ("00222", 222)] {
        let source = format!("Port {value}");
        let doc = Document::parse("config", &source).unwrap();
        assert_eq!(doc.directives[0].args, [value]);
        let config = SshConfig::parse(&source).unwrap();
        assert_eq!(config.resolve("example").unwrap().port, expected);
    }
}

#[test]
fn checks_inactive_syntax_and_reports_the_offending_line() {
    for (line, kind) in [
        ("User # missing", ErrorKind::MissingArgument),
        ("LocalForward 8080", ErrorKind::MissingArgument),
        ("Port no", ErrorKind::InvalidPort),
        ("Port -1", ErrorKind::InvalidPort),
        ("Port 0", ErrorKind::InvalidPort),
        ("Port 65536", ErrorKind::InvalidPort),
        ("User one two", ErrorKind::Syntax),
        ("Unknown 'bad", ErrorKind::Syntax),
    ] {
        let error = Document::parse("config", format!("Host never\n  {line}")).unwrap_err();
        assert_eq!(error.kind, kind);
        assert!(error.to_string().starts_with("config:2:3:"));
    }
}

#[test]
fn parses_match_without_loading_includes_or_running_commands() {
    let source =
        "Include /missing/config\r\n  MaTcH !UsEr=Jane exec \"missing-command %h\" # note\r\n";
    let doc = Document::parse("config", source).unwrap();
    assert_eq!(doc.to_string(), source);
    assert_eq!(
        doc.directives[1].args,
        ["!UsEr=Jane", "exec", "missing-command %h"]
    );
}

#[test]
fn reports_invalid_match_at_the_header() {
    for (criteria, kind) in [
        ("localnetwork 127.0.0.1,::1/129", ErrorKind::InvalidValue),
        ("!localnetwork=+127.0.0.1", ErrorKind::InvalidValue),
        ("user", ErrorKind::MissingArgument),
        ("all final", ErrorKind::Syntax),
        ("sessiontype=shell", ErrorKind::Unsupported),
        ("unknown value", ErrorKind::Unsupported),
    ] {
        let error =
            Document::parse("nested.conf", format!("Host never\n  Match {criteria}")).unwrap_err();
        assert_eq!(error.kind, kind);
        assert!(error.to_string().starts_with("nested.conf:2:3:"));
    }
}

#[test]
fn sections_borrow_headers_arguments_and_bodies_in_source_order() {
    let doc = Document::parse(
        "config",
        "User jane\nHost x\nHost x\n Include more\n Match all\nMatch all",
    )
    .unwrap();
    let d = &doc.directives;
    let sections = doc.sections().collect::<Vec<_>>();
    assert_eq!(sections.len(), 5);
    assert_eq!(sections[0].kind, SectionKind::Global);
    assert!(sections[0].header.is_none());
    assert!(std::ptr::eq(sections[0].directives, &d[..1]));
    for (section, index) in sections[1..].iter().zip([1, 2, 4, 5]) {
        assert!(std::ptr::eq(section.header.unwrap(), &d[index]));
        let args = match section.kind {
            SectionKind::Host(args) if index < 4 => args,
            SectionKind::Match(args) if index >= 4 => args,
            _ => panic!("unexpected section kind"),
        };
        assert!(std::ptr::eq(args, d[index].args.as_slice()));
        if index == 2 {
            assert!(std::ptr::eq(section.directives, &d[3..4]));
        } else {
            assert!(section.directives.is_empty());
        }
    }
    for (source, count) in [("# comment", 0), ("Host x", 1), ("Match all", 1)] {
        assert_eq!(
            Document::parse("config", source)
                .unwrap()
                .sections()
                .count(),
            count
        );
    }
}
